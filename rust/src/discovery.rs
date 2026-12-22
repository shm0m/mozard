use std::sync::LazyLock;

use regex::Regex;
use reqwest::Method;
use serde_json::Value;

use crate::connectors::{HttpRag, Probe, as_text, details};
use crate::error::{Error, ErrorKind, Result};
use crate::http::{HttpClient, Request};
use crate::models::{Component, ComponentKind, Details};
use crate::redact::pattern;

const SCHEMA_PATHS: [&str; 3] = ["/openapi.json", "/swagger.json", "/v3/api-docs"];
const FINGERPRINT_HEADERS: [&str; 5] = ["server", "x-powered-by", "via", "x-ratelimit-limit", "ratelimit-limit"];
const MAX_LISTED_PATHS: usize = 25;
static SENSITIVE_PATH: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"(?i)ingest|upload|document|collection|index|admin|debug|internal|/config(?:/|$)"));
static PATH_PARAMETER: LazyLock<Regex> = LazyLock::new(|| pattern(r"\{[^{}]*\}"));

fn unreachable_only<T>(outcome: Result<T>) -> Result<std::result::Result<T, Error>> {
    match outcome {
        Err(error) if error.kind != ErrorKind::Connector => Err(error),
        other => Ok(other),
    }
}

fn listed(paths: &[&str]) -> Value {
    paths[..paths.len().min(MAX_LISTED_PATHS)].join(",").into()
}

fn schema_details(path: &str, schema: &Value) -> Option<Details> {
    let mut paths: Vec<&str> = schema.get("paths")?.as_object()?.keys().map(String::as_str).collect();
    if paths.is_empty() {
        return None;
    }
    paths.sort_unstable();
    let sensitive: Vec<&str> = paths
        .iter()
        .copied()
        .filter(|path| SENSITIVE_PATH.is_match(&PATH_PARAMETER.replace_all(path, "")))
        .collect();
    let title: String = schema
        .pointer("/info/title")
        .map(as_text)
        .unwrap_or_default()
        .chars()
        .take(120)
        .collect();
    let mut found = details([("public_schema", path.to_owned()), ("schema_title", title)]);
    found.insert("schema_paths".to_owned(), listed(&paths));
    found.insert("sensitive_paths".to_owned(), listed(&sensitive));
    Some(found)
}

pub async fn http_surface(rag: &HttpRag, http: &HttpClient) -> Result<Component> {
    let origin = rag.origin();
    let transport = origin.split(':').next().unwrap_or_default().to_owned();
    let mut found = details([("transport", transport)]);
    match unreachable_only(rag.probe(http, Probe::default()).await)? {
        Err(error) => {
            found.insert("probe_error".to_owned(), error.to_string().into());
        }
        Ok(exchange) => {
            found.insert("probe_status".to_owned(), exchange.status.to_string().into());
            for name in FINGERPRINT_HEADERS {
                if exchange.headers.contains_key(name) {
                    found.insert(name.to_owned(), exchange.header(name).into());
                }
            }
        }
    }
    let mut probe_errors = Vec::new();
    for path in SCHEMA_PATHS {
        let request = Request::new(Method::GET, format!("{origin}{path}")).retry(false);
        let exchange = match unreachable_only(http.send(request).await)? {
            Ok(exchange) => exchange,
            Err(error) => {
                probe_errors.push(format!("{path}: {error}"));
                continue;
            }
        };
        let schema = exchange.ok().then(|| exchange.json().ok()).flatten();
        if let Some(described) = schema.and_then(|schema| schema_details(path, &schema)) {
            found.extend(described);
            break;
        }
    }
    if !probe_errors.is_empty() {
        let errors: String = probe_errors.join("; ").chars().take(500).collect();
        found.insert("schema_probe_errors".to_owned(), errors.into());
    }
    Ok(Component {
        kind: ComponentKind::ApiEndpoint,
        name: origin,
        provider: "http".to_owned(),
        source: "discovery".to_owned(),
        details: found,
    })
}
