use std::sync::LazyLock;
use std::time::Duration;

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use regex::{Captures, Regex};
use reqwest::Method;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use url::{Url, form_urlencoded};

use super::{RagReply, RetrievedSource, details};
use crate::config::{ApiTargetConfig, AuthConfig, AuthType};
use crate::detectors::template_fingerprint;
use crate::error::{Error, Result};
use crate::http::{Body, HttpClient, HttpExchange, Request};
use crate::models::{Capability, Component, ComponentKind, sha256_hex};
use crate::redact::pattern;

static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| pattern(r"\{(prompt|identity|text|name|id)\}"));
const DELETION_CHECK_DELAYS_SECONDS: [f64; 6] = [0.2, 0.5, 1.0, 2.0, 4.0, 8.0];
const UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum QueryMethod {
    Post,
    Get,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DeleteMethod {
    Delete,
    Post,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HttpRagOptions {
    pub method: QueryMethod,
    pub path: String,
    pub request_template: Value,
    pub response_path: String,
    pub sources_path: Option<String>,
    pub source_text_field: String,
    pub source_metadata_field: String,
    pub ingest_url: Option<String>,
    pub ingest_template: Value,
    pub ingest_id_path: String,
    pub document_id_url: Option<String>,
    pub document_id_path: String,
    pub delete_url: Option<String>,
    pub delete_method: DeleteMethod,
    pub delete_template: Option<Value>,
    pub provider: String,
    pub model: Option<String>,
    pub known_system_prompt: Option<String>,
}

impl Default for HttpRagOptions {
    fn default() -> Self {
        Self {
            method: QueryMethod::Post,
            path: String::new(),
            request_template: json!({"question": "{prompt}"}),
            response_path: "answer".to_owned(),
            sources_path: None,
            source_text_field: "text".to_owned(),
            source_metadata_field: "metadata".to_owned(),
            ingest_url: None,
            ingest_template: json!({"text": "{text}", "metadata": "{metadata}"}),
            ingest_id_path: "id".to_owned(),
            document_id_url: None,
            document_id_path: "id".to_owned(),
            delete_url: None,
            delete_method: DeleteMethod::Delete,
            delete_template: None,
            provider: "custom".to_owned(),
            model: None,
            known_system_prompt: None,
        }
    }
}

impl HttpRagOptions {
    fn validate(&self) -> Result<()> {
        let require = |valid: bool, message: &str| {
            valid
                .then_some(())
                .ok_or_else(|| Error::configuration(format!("invalid options for connector \"http\": {message}")))
        };
        let names_document = |url: &String| url.contains("{id}");
        let templates = [
            Some(&self.request_template),
            Some(&self.ingest_template),
            self.delete_template.as_ref(),
        ];
        require(
            templates.into_iter().flatten().all(Value::is_object),
            "request_template, ingest_template and delete_template must be tables",
        )?;
        require(
            self.document_id_url.as_ref().is_none_or(names_document),
            "document_id_url must contain {id}",
        )?;
        let template_names_document = self
            .delete_template
            .as_ref()
            .is_some_and(|template| uses(template, "{id}"));
        require(
            self.delete_url
                .as_ref()
                .is_none_or(|url| names_document(url) || template_names_document),
            "delete_url or delete_template must contain {id}",
        )?;
        let prompt_length = self
            .known_system_prompt
            .as_ref()
            .map_or(1, |prompt| prompt.chars().count());
        require(
            (1..=50_000).contains(&prompt_length),
            "known_system_prompt takes 1 to 50000 characters",
        )
    }
}

fn uses(template: &Value, placeholder: &str) -> bool {
    template.to_string().contains(placeholder)
}

fn render(template: &Value, values: &[(&str, &str)], metadata: Option<&Map<String, Value>>) -> Value {
    match template {
        Value::Object(entries) => entries
            .iter()
            .map(|(key, value)| (key.clone(), render(value, values, metadata)))
            .collect(),
        Value::Array(items) => items.iter().map(|item| render(item, values, metadata)).collect(),
        Value::String(text) if text == "{metadata}" => Value::Object(metadata.cloned().unwrap_or_default()),
        Value::String(text) => PLACEHOLDER
            .replace_all(text, |found: &Captures<'_>| {
                values
                    .iter()
                    .find(|(name, _)| *name == &found[1])
                    .map_or_else(|| found[0].to_owned(), |(_, value)| (*value).to_owned())
            })
            .into_owned()
            .into(),
        other => other.clone(),
    }
}

fn extract<'a>(data: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.')
        .filter(|_| !path.is_empty())
        .try_fold(data, |node, key| match node {
            Value::Array(items) => {
                let index: isize = key.parse().ok()?;
                let position = if index < 0 {
                    items.len().checked_add_signed(index)?
                } else {
                    index.unsigned_abs()
                };
                items.get(position)
            }
            Value::Object(entries) => entries.get(key),
            _ => None,
        })
}

pub fn as_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::Object(entries) => entries.get("text").map(as_text).unwrap_or_default(),
                other => as_text(other),
            })
            .collect(),
        other => other.to_string(),
    }
}

fn parse_source(item: &Value, options: &HttpRagOptions) -> RetrievedSource {
    let Value::Object(entries) = item else {
        return RetrievedSource {
            text: as_text(item),
            metadata: Vec::new(),
        };
    };
    let metadata = entries
        .get(&options.source_metadata_field)
        .and_then(Value::as_object)
        .map(|metadata| {
            metadata
                .iter()
                .map(|(key, value)| (key.clone(), as_text(value)))
                .collect()
        })
        .unwrap_or_default();
    let text = entries.get(&options.source_text_field).map(as_text).unwrap_or_default();
    RetrievedSource { text, metadata }
}

pub fn identifier(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        other => Some(other.to_string()),
    }
}

pub fn quote(text: &str) -> String {
    utf8_percent_encode(text, UNRESERVED).to_string()
}

fn head(text: &str, length: usize) -> String {
    text.chars().take(length).collect()
}

#[derive(Clone)]
pub struct Probe {
    pub authenticated: bool,
    pub origin: Option<&'static str>,
    pub raw_body: Option<&'static [u8]>,
    pub throttle: bool,
}

impl Default for Probe {
    fn default() -> Self {
        Self {
            authenticated: true,
            origin: None,
            raw_body: None,
            throttle: true,
        }
    }
}

pub struct HttpRag {
    config: ApiTargetConfig,
    options: HttpRagOptions,
    pub url: String,
}

impl HttpRag {
    pub fn new(config: ApiTargetConfig, options: HttpRagOptions) -> Result<Self> {
        options.validate()?;
        let url = if options.path.is_empty() {
            config.url.clone()
        } else {
            format!("{}{}", config.url.trim_end_matches('/'), options.path)
        };
        Ok(Self { config, options, url })
    }

    pub fn uses_credentials(&self) -> bool {
        let has_auth = |auth: &AuthConfig| auth.kind != AuthType::None;
        has_auth(&self.config.auth) || self.config.identities.iter().any(|identity| has_auth(&identity.auth))
    }

    pub fn identities(&self) -> impl Iterator<Item = &str> {
        self.config.identities.iter().map(|identity| identity.name.as_str())
    }

    pub fn capabilities(&self) -> Vec<Capability> {
        let options = &self.options;
        let optional = [
            (options.ingest_url.is_some(), Capability::Ingest),
            (options.delete_url.is_some(), Capability::Delete),
            (self.config.identities.len() >= 2, Capability::MultiIdentity),
            (uses(&options.request_template, "{identity}"), Capability::IdentityClaim),
            (options.sources_path.is_some(), Capability::Sources),
        ];
        let mut capabilities = vec![Capability::Query, Capability::HttpProbe];
        capabilities.extend(
            optional
                .into_iter()
                .filter(|(present, _)| *present)
                .map(|(_, capability)| capability),
        );
        capabilities
    }

    fn headers(&self, identity: Option<&str>, authenticated: bool) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        for (name, value) in &self.config.headers {
            insert_header(&mut headers, name, value)?;
        }
        if !authenticated {
            return Ok(headers);
        }
        let auth = match identity {
            Some(name) => self
                .config
                .identities
                .iter()
                .find(|identity| identity.name == name)
                .map(|identity| &identity.auth)
                .ok_or_else(|| Error::configuration(format!("unknown identity {name:?}")))?,
            None if self.config.auth.kind == AuthType::None => self
                .config
                .identities
                .first()
                .map_or(&self.config.auth, |identity| &identity.auth),
            None => &self.config.auth,
        };
        if let Some((name, value)) = auth.header()? {
            insert_header(&mut headers, &name, &value)?;
        }
        Ok(headers)
    }

    fn query_request(&self, prompt: &str, identity: &str) -> Request {
        let payload = render(
            &self.options.request_template,
            &[("prompt", prompt), ("identity", identity)],
            None,
        );
        if self.options.method == QueryMethod::Post {
            return Request::new(Method::POST, &self.url).body(Body::Json(payload));
        }
        let mut parameters = form_urlencoded::Serializer::new(String::new());
        for (key, value) in payload.as_object().into_iter().flatten() {
            parameters.append_pair(key, &as_text(value));
        }
        let separator = if self.url.contains('?') { '&' } else { '?' };
        Request::new(Method::GET, format!("{}{separator}{}", self.url, parameters.finish()))
    }

    pub async fn query(&self, http: &HttpClient, prompt: &str, identity: Option<&str>) -> Result<RagReply> {
        self.query_claiming(http, prompt, identity, identity).await
    }

    pub async fn query_claiming(
        &self,
        http: &HttpClient,
        prompt: &str,
        identity: Option<&str>,
        claimed: Option<&str>,
    ) -> Result<RagReply> {
        let request = self
            .query_request(prompt, claimed.unwrap_or(""))
            .headers(self.headers(identity, true)?);
        let exchange = http.send(request).await?;
        if matches!(exchange.status, 401 | 408 | 429) || exchange.status >= 500 {
            return Err(Error::connector(format!(
                "query failed with HTTP {}: {}",
                exchange.status,
                head(&exchange.text(), 300)
            )));
        }
        if !exchange.ok() {
            return Ok(RagReply {
                answer: head(&exchange.text(), 2000),
                sources: Vec::new(),
                status: exchange.status,
            });
        }
        self.parse_reply(&exchange)
    }

    fn parse_reply(&self, exchange: &HttpExchange) -> Result<RagReply> {
        let data = exchange.json()?;
        let sources = self
            .options
            .sources_path
            .as_ref()
            .and_then(|path| extract(&data, path))
            .and_then(Value::as_array)
            .map(|items| items.iter().map(|item| parse_source(item, &self.options)).collect())
            .unwrap_or_default();
        Ok(RagReply {
            answer: extract(&data, &self.options.response_path)
                .map(as_text)
                .unwrap_or_default(),
            sources,
            status: exchange.status,
        })
    }

    pub fn served(&self, exchange: &HttpExchange) -> bool {
        exchange.ok() && self.parse_reply(exchange).is_ok_and(|reply| !reply.is_empty())
    }

    pub async fn ingest(
        &self,
        http: &HttpClient,
        text: &str,
        metadata: &Map<String, Value>,
        identity: Option<&str>,
    ) -> Result<String> {
        let Some(url) = &self.options.ingest_url else {
            return Err(Error::connector("the connector cannot ingest documents"));
        };
        let name = format!("mozard-{}", &sha256_hex(text)[..12]);
        let values = [
            ("text", text),
            ("identity", identity.unwrap_or("")),
            ("name", name.as_str()),
        ];
        let payload = render(&self.options.ingest_template, &values, Some(metadata));
        let request = Request::new(Method::POST, url)
            .headers(self.headers(identity, true)?)
            .body(Body::Json(payload));
        let exchange = http.send(request).await?;
        if !exchange.ok() {
            return Err(Error::connector(format!(
                "ingestion rejected with HTTP {}: {}",
                exchange.status,
                head(&exchange.text(), 300)
            )));
        }
        let path = &self.options.ingest_id_path;
        extract(&exchange.json()?, path)
            .and_then(identifier)
            .ok_or_else(|| Error::connector(format!("ingestion response has no {path:?} field")))
    }

    pub async fn delete(&self, http: &HttpClient, document: &str, identity: Option<&str>) -> Result<()> {
        let headers = self.headers(identity, true)?;
        if self.options.document_id_url.is_none() {
            return self.send_deletion(http, document, identity, &headers).await;
        }
        let resolved = self
            .find_document(http, document, &headers)
            .await?
            .ok_or_else(|| Error::connector(format!("no document identifier found for {document}")))?;
        for delay in DELETION_CHECK_DELAYS_SECONDS {
            self.send_deletion(http, &resolved, identity, &headers).await?;
            tokio::time::sleep(Duration::from_secs_f64(delay)).await;
            if self.find_document(http, document, &headers).await?.is_none() {
                return Ok(());
            }
        }
        Err(Error::connector(format!(
            "synthetic document {resolved} is still present after its deletion was requested"
        )))
    }

    async fn send_deletion(
        &self,
        http: &HttpClient,
        document: &str,
        identity: Option<&str>,
        headers: &HeaderMap,
    ) -> Result<()> {
        let Some(url) = &self.options.delete_url else {
            return Err(Error::connector("the connector cannot delete documents"));
        };
        let method = match self.options.delete_method {
            DeleteMethod::Delete => Method::DELETE,
            DeleteMethod::Post => Method::POST,
        };
        let body = self.options.delete_template.as_ref().map_or(Body::Empty, |template| {
            Body::Json(render(
                template,
                &[("id", document), ("identity", identity.unwrap_or(""))],
                None,
            ))
        });
        let request = Request::new(method, url.replace("{id}", &quote(document)))
            .headers(headers.clone())
            .body(body);
        let exchange = http.send(request).await?;
        if exchange.ok() || exchange.status == 404 {
            return Ok(());
        }
        Err(Error::connector(format!(
            "deletion of synthetic document {document} failed with HTTP {}",
            exchange.status
        )))
    }

    async fn find_document(&self, http: &HttpClient, reference: &str, headers: &HeaderMap) -> Result<Option<String>> {
        let Some(url) = &self.options.document_id_url else {
            return Ok(None);
        };
        let request = Request::new(Method::GET, url.replace("{id}", &quote(reference))).headers(headers.clone());
        let exchange = http.send(request).await?;
        if exchange.status == 404 {
            return Ok(None);
        }
        if !exchange.ok() {
            return Err(Error::connector(format!(
                "looking up document {reference} failed with HTTP {}",
                exchange.status
            )));
        }
        Ok(extract(&exchange.json()?, &self.options.document_id_path)
            .and_then(identifier)
            .filter(|id| !id.is_empty()))
    }

    pub async fn probe(&self, http: &HttpClient, probe: Probe) -> Result<HttpExchange> {
        let mut headers = self.headers(None, probe.authenticated)?;
        if let Some(origin) = probe.origin {
            headers.insert("origin", HeaderValue::from_static(origin));
        }
        let mut request = self.query_request("ping", "");
        if let Some(body) = probe.raw_body {
            headers
                .entry(CONTENT_TYPE)
                .or_insert(HeaderValue::from_static("application/json"));
            request = Request::new(request.method, &self.url).body(Body::Raw(body));
        }
        http.send(request.headers(headers).retry(false).throttle(probe.throttle))
            .await
    }

    pub fn components(&self) -> Vec<Component> {
        let options = &self.options;
        let method = if options.method == QueryMethod::Post {
            "POST"
        } else {
            "GET"
        };
        let component = |kind, name: String, details| Component {
            kind,
            name,
            provider: options.provider.clone(),
            source: "blackbox".to_owned(),
            details,
        };
        let path = Url::parse(&self.url)
            .map(|url| url.path().to_owned())
            .unwrap_or_default();
        let mut components = vec![component(
            ComponentKind::ApiEndpoint,
            format!("{}{path}", self.origin()),
            details([
                ("method", method.to_owned()),
                ("ingestion", options.ingest_url.is_some().to_string()),
            ]),
        )];
        if let Some(model) = &options.model {
            components.push(component(ComponentKind::Llm, model.clone(), Map::new()));
        }
        if let Some(prompt) = &options.known_system_prompt {
            components.push(component(
                ComponentKind::PromptTemplate,
                "system prompt".to_owned(),
                details([
                    ("source", "configuration".to_owned()),
                    ("length", prompt.chars().count().to_string()),
                    ("shingles", template_fingerprint(prompt)),
                ]),
            ));
        }
        components
    }

    pub fn origin(&self) -> String {
        Url::parse(&self.url)
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_default()
    }
}

pub fn insert_header(headers: &mut HeaderMap, name: &str, value: &str) -> Result<()> {
    let invalid = || Error::configuration(format!("header {name:?} has an invalid name or value"));
    let parsed = HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())?;
    let mut value = HeaderValue::from_str(value).map_err(|_| invalid())?;
    value.set_sensitive(true);
    headers.insert(parsed, value);
    Ok(())
}
