use std::sync::LazyLock;

use regex::Regex;
use reqwest::Method;
use serde_json::{Map, Value, json};

use crate::config::{LimitsConfig, parse_config, parse_toml};
use crate::error::{Error, Result};
use crate::http::{HttpClient, Request};
use crate::openapi::InferredApi;
use crate::redact::pattern;
use crate::scope::{ScopeGuard, authorized_hosts, host_of, is_loopback_host};

const MAX_SCHEMA_BYTES: usize = 20_000_000;
static NOT_VARIABLE: LazyLock<Regex> = LazyLock::new(|| pattern("[^A-Z0-9]"));

pub async fn read_schema(source: &str, allow_private: bool) -> Result<Value> {
    if source.starts_with("http://") || source.starts_with("https://") {
        return download_schema(source, allow_private).await;
    }
    let unreadable = |error: &dyn std::fmt::Display| {
        Error::configuration(format!("cannot read the OpenAPI JSON document {source}: {error}"))
    };
    let content = std::fs::read(source).map_err(|error| unreadable(&error))?;
    serde_json::from_slice(&content).map_err(|error| unreadable(&error))
}

async fn download_schema(source: &str, allow_private: bool) -> Result<Value> {
    let host = host_of(source).unwrap_or_default();
    let guard = ScopeGuard::new(&authorized_hosts(&host), allow_private || is_loopback_host(&host))?;
    let mut limits = LimitsConfig::default();
    limits.max_response_bytes = MAX_SCHEMA_BYTES;
    let http = HttpClient::new(guard, limits, None)?;
    let exchange = http.send(Request::new(Method::GET, source)).await?;
    if !exchange.ok() {
        return Err(Error::configuration(format!(
            "{source} answered with HTTP {}",
            exchange.status
        )));
    }
    exchange.json()
}

fn to_toml(value: &Value) -> Option<toml::Value> {
    Some(match value {
        Value::Null => return None,
        Value::Bool(flag) => (*flag).into(),
        Value::String(text) => text.as_str().into(),
        Value::Number(number) => match number.as_i64() {
            Some(integer) => integer.into(),
            None => number.as_f64()?.into(),
        },
        Value::Array(items) => toml::Value::Array(items.iter().filter_map(to_toml).collect()),
        Value::Object(entries) => toml::Value::Table(
            entries
                .iter()
                .filter_map(|(key, value)| Some((key.clone(), to_toml(value)?)))
                .collect(),
        ),
    })
}

fn table(header: &str, values: &Value) -> String {
    let mut lines = vec![header.to_owned()];
    for (key, value) in values.as_object().into_iter().flatten() {
        let empty = value.as_object().is_some_and(Map::is_empty);
        if let Some(value) = to_toml(value).filter(|_| !empty) {
            lines.push(format!("{key} = {value}"));
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

pub fn starter_config(api: &InferredApi, identities: &[String], allow_private: bool) -> Result<String> {
    let host = host_of(&api.url).ok_or_else(|| Error::configuration(format!("{} is not an absolute URL", api.url)))?;
    let credentials = |variable: String| {
        let mut auth = api.auth.clone();
        if !auth.is_empty() {
            auth.insert("token_env".to_owned(), variable.into());
        }
        Value::Object(auth)
    };
    let mut tables = vec![
        table("[target]", &json!({"name": host})),
        table(
            "[target.api]",
            &json!({"connector": "http", "url": api.url, "auth": credentials("RAG_API_TOKEN".to_owned())}),
        ),
        table("[target.api.options]", &Value::Object(api.options.clone())),
    ];
    for identity in identities {
        let label = identity.to_uppercase();
        let variable = format!("RAG_{}_TOKEN", NOT_VARIABLE.replace_all(&label, "_"));
        let declared = json!({"name": identity, "auth": credentials(variable)});
        tables.push(table("[[target.api.identities]]", &declared));
    }
    let scope = json!({
        "allowed_hosts": authorized_hosts(&host),
        "allow_private_networks": allow_private || is_loopback_host(&host),
        "allow_ingestion": false,
    });
    let limits = json!({"max_requests": 400, "concurrency": 4, "requests_per_second": 5, "timeout_seconds": 30});
    let audit = json!({"mode": "blackbox", "profile": "quick", "fail_on": "high", "exposure": "internal"});
    tables.extend([
        table("[scope]", &scope),
        table("[limits]", &limits),
        table("[audit]", &audit),
    ]);
    let content = tables.join("\n");
    parse_config(parse_toml(&content, "the generated configuration")?)?;
    Ok(content)
}
