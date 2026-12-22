use std::sync::{LazyLock, OnceLock, RwLock};

use regex::{Captures, Regex};
use serde_json::{Map, Value};

use crate::models::utc_now;

const MASK: &str = "[REDACTED]";
const MIN_SECRET_LENGTH: usize = 4;

static SECRETS: RwLock<Vec<String>> = RwLock::new(Vec::new());
static LABELLED_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r#"(?i)(authorization|api[-_]?key|x-api-key|token|password|secret)(["'\s:=]+)(bearer\s+)?[^\s"',}]+"#)
});
static SECRET_FORMATS: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r"\bsk-[A-Za-z0-9_-]{16,}\b|\bAKIA[0-9A-Z]{16}\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
    )
});

pub fn pattern(expression: &str) -> Regex {
    Regex::new(expression).expect("built-in pattern")
}

pub fn register(secret: &str) {
    if secret.chars().count() < MIN_SECRET_LENGTH {
        return;
    }
    let mut secrets = SECRETS.write().unwrap_or_else(|poisoned| poisoned.into_inner());
    if !secrets.iter().any(|known| known == secret) {
        secrets.push(secret.to_owned());
        secrets.sort_by_key(|known| std::cmp::Reverse(known.len()));
    }
}

pub fn redact(text: &str) -> String {
    let mut masked = text.to_owned();
    for secret in SECRETS.read().unwrap_or_else(|poisoned| poisoned.into_inner()).iter() {
        if masked.contains(secret.as_str()) {
            masked = masked.replace(secret.as_str(), MASK);
        }
    }
    let masked = LABELLED_SECRET.replace_all(&masked, |found: &Captures<'_>| {
        format!("{}{}{MASK}", &found[1], &found[2])
    });
    SECRET_FORMATS.replace_all(&masked, MASK).into_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Debug,
    Info,
    Warning,
    Error,
}

static THRESHOLD: OnceLock<LogLevel> = OnceLock::new();

pub fn configure_logging(default: LogLevel) {
    let level = match std::env::var("MOZARD_LOG_LEVEL")
        .unwrap_or_default()
        .to_uppercase()
        .as_str()
    {
        "DEBUG" => LogLevel::Debug,
        "INFO" => LogLevel::Info,
        "WARNING" => LogLevel::Warning,
        "ERROR" | "CRITICAL" => LogLevel::Error,
        _ => default,
    };
    THRESHOLD.get_or_init(|| level);
}

pub fn log_event(level: LogLevel, message: &str, fields: &[(&str, Value)]) {
    if level < THRESHOLD.get().copied().unwrap_or(LogLevel::Warning) {
        return;
    }
    let mut payload = Map::new();
    payload.insert("ts".into(), utc_now().to_rfc3339().into());
    payload.insert("level".into(), format!("{level:?}").to_lowercase().into());
    payload.insert("message".into(), message.into());
    for (name, value) in fields {
        payload.insert((*name).to_owned(), value.clone());
    }
    eprintln!("{}", redact(&Value::Object(payload).to_string()));
}
