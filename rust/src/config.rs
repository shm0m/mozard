use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::error::{Error, Result};
use crate::models::{AuditMode, Level, Profile, Severity};
use crate::redact::{self, pattern};

static SECRET_HEADER: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?i)auth|key|token|secret|cookie|password"));
static IDENTITY_NAME: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[A-Za-z0-9_.-]{1,64}$"));
static PROXY_URL: LazyLock<Regex> = LazyLock::new(|| pattern(r"^https?://[A-Za-z0-9.-]+(:\d{1,5})?/?$"));

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthType {
    #[default]
    None,
    Bearer,
    Header,
    Password,
}

#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthConfig {
    #[serde(rename = "type")]
    pub kind: AuthType,
    pub header: Option<String>,
    pub token_env: Option<String>,
    token: Option<Secret>,
}

impl AuthConfig {
    fn validate(&self) -> Result<()> {
        let has_source = self.token.is_some() || self.token_env.as_deref().is_some_and(|name| !name.is_empty());
        if self.kind != AuthType::None && !has_source {
            return Err(Error::configuration(
                "invalid configuration: authentication requires token_env or token",
            ));
        }
        Ok(())
    }

    pub fn secret(&self) -> Result<Option<String>> {
        if self.kind == AuthType::None {
            return Ok(None);
        }
        let value = match (&self.token, &self.token_env) {
            (Some(token), _) => token.0.clone(),
            (None, Some(variable)) => std::env::var(variable)
                .ok()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| Error::configuration(format!("environment variable {variable} is not set")))?,
            (None, None) => return Ok(None),
        };
        redact::register(&value);
        Ok(Some(value))
    }

    pub fn header(&self) -> Result<Option<(String, String)>> {
        let Some(value) = self.secret()? else {
            return Ok(None);
        };
        let name = self.header.clone().unwrap_or_else(|| "Authorization".to_owned());
        match self.kind {
            AuthType::Password => Err(Error::configuration(
                "password authentication only applies to database connectors",
            )),
            AuthType::Bearer => Ok(Some((name, format!("Bearer {value}")))),
            _ => Ok(Some((name, value))),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    pub name: String,
    #[serde(default)]
    pub auth: AuthConfig,
}

fn default_connector() -> String {
    "http".to_owned()
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiTargetConfig {
    #[serde(default = "default_connector")]
    pub connector: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub identities: Vec<IdentityConfig>,
    #[serde(default)]
    pub options: Map<String, Value>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VectorStoreConfig {
    pub connector: String,
    pub url: String,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub options: Map<String, Value>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TargetConfig {
    pub name: String,
    pub api: Option<ApiTargetConfig>,
    sdk: Option<Value>,
    pub vector_stores: Vec<VectorStoreConfig>,
}

impl Default for TargetConfig {
    fn default() -> Self {
        Self {
            name: "rag-target".to_owned(),
            api: None,
            sdk: None,
            vector_stores: Vec::new(),
        }
    }
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ScopeConfig {
    pub allowed_hosts: Vec<String>,
    pub allow_private_networks: bool,
    pub allow_ingestion: bool,
    pub proxy: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    pub max_requests: u64,
    pub concurrency: usize,
    pub requests_per_second: f64,
    pub timeout_seconds: f64,
    pub max_response_bytes: usize,
    pub max_retries: u32,
    pub burst_size: usize,
    pub indexing_timeout_seconds: f64,
    sdk_timeout_seconds: Option<f64>,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_requests: 400,
            concurrency: 4,
            requests_per_second: 5.0,
            timeout_seconds: 30.0,
            max_response_bytes: 2_000_000,
            max_retries: 2,
            burst_size: 12,
            indexing_timeout_seconds: 5.0,
            sdk_timeout_seconds: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Exposure {
    Internet,
    #[default]
    Internal,
    Local,
}

impl Exposure {
    pub fn level(self) -> Level {
        match self {
            Self::Internet => Level::High,
            Self::Internal => Level::Medium,
            Self::Local => Level::Low,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuditSettings {
    pub mode: AuditMode,
    pub profile: Profile,
    pub fail_on: Option<Severity>,
    pub min_coverage: f64,
    pub exposure: Exposure,
    pub include_tests: Vec<String>,
    pub exclude_tests: Vec<String>,
    pub seed: i64,
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self {
            mode: AuditMode::Blackbox,
            profile: Profile::Quick,
            fail_on: Some(Severity::High),
            min_coverage: 0.0,
            exposure: Exposure::Internal,
            include_tests: Vec::new(),
            exclude_tests: Vec::new(),
            seed: 1337,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub target: TargetConfig,
    #[serde(default)]
    pub scope: ScopeConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub audit: AuditSettings,
}

fn require(condition: bool, message: &str) -> Result<()> {
    if condition {
        return Ok(());
    }
    Err(Error::configuration(format!("invalid configuration: {message}")))
}

impl Config {
    pub fn uses_api(&self) -> bool {
        self.target.api.is_some() && self.audit.mode != AuditMode::Whitebox
    }

    pub fn uses_vector_stores(&self) -> bool {
        !self.target.vector_stores.is_empty() && self.audit.mode != AuditMode::Blackbox
    }

    pub fn auth_configs(&self) -> impl Iterator<Item = &AuthConfig> {
        let api = self
            .target
            .api
            .iter()
            .flat_map(|api| std::iter::once(&api.auth).chain(api.identities.iter().map(|identity| &identity.auth)));
        api.chain(self.target.vector_stores.iter().map(|store| &store.auth))
    }

    fn validate(&self) -> Result<()> {
        self.validate_limits()?;
        self.auth_configs().try_for_each(AuthConfig::validate)?;
        require(
            (1..=128).contains(&self.target.name.chars().count()),
            "target.name must have 1 to 128 characters",
        )?;
        require(
            self.target.sdk.is_none(),
            "[target.sdk] inspects Python objects in process and needs the Python edition of MOZARD",
        )?;
        if let Some(api) = &self.target.api {
            let mut names = HashSet::new();
            for identity in &api.identities {
                require(
                    IDENTITY_NAME.is_match(&identity.name),
                    "identity names take 1 to 64 letters, digits, '_', '.' or '-'",
                )?;
                require(names.insert(&identity.name), "identity names must be unique")?;
            }
            for (name, value) in &api.headers {
                if SECRET_HEADER.is_match(name) {
                    redact::register(value);
                }
            }
        }
        if let Some(proxy) = &self.scope.proxy {
            require(
                PROXY_URL.is_match(proxy),
                "scope.proxy must be an http(s) URL without credentials",
            )?;
        }
        let has_api = self.target.api.is_some();
        let has_stores = !self.target.vector_stores.is_empty();
        match self.audit.mode {
            AuditMode::Blackbox => require(has_api, "blackbox mode requires [target.api]")?,
            AuditMode::Whitebox => require(has_stores, "whitebox mode requires [[target.vector_stores]]")?,
            AuditMode::Hybrid => require(
                has_api && has_stores,
                "hybrid mode requires [target.api] and [[target.vector_stores]]",
            )?,
        }
        require(
            !self.scope.allowed_hosts.is_empty(),
            "scope.allowed_hosts is empty: every network target must be explicitly authorized",
        )
    }

    fn validate_limits(&self) -> Result<()> {
        let limits = &self.limits;
        let positive = |value: f64, maximum: f64| value > 0.0 && value <= maximum;
        let checks = [
            (
                (1..=100_000).contains(&limits.max_requests),
                "limits.max_requests must be between 1 and 100000",
            ),
            (
                (1..=64).contains(&limits.concurrency),
                "limits.concurrency must be between 1 and 64",
            ),
            (
                positive(limits.requests_per_second, 1000.0),
                "limits.requests_per_second must be above 0 and at most 1000",
            ),
            (
                positive(limits.timeout_seconds, 600.0),
                "limits.timeout_seconds must be above 0 and at most 600",
            ),
            (
                (1024..=100_000_000).contains(&limits.max_response_bytes),
                "limits.max_response_bytes must be between 1024 and 100000000",
            ),
            (limits.max_retries <= 5, "limits.max_retries must be at most 5"),
            (
                (2..=200).contains(&limits.burst_size),
                "limits.burst_size must be between 2 and 200",
            ),
            (
                (0.0..=300.0).contains(&limits.indexing_timeout_seconds),
                "limits.indexing_timeout_seconds must be between 0 and 300",
            ),
            (
                limits.sdk_timeout_seconds.is_none_or(|value| positive(value, 600.0)),
                "limits.sdk_timeout_seconds must be above 0 and at most 600",
            ),
            (
                (0.0..=1.0).contains(&self.audit.min_coverage),
                "audit.min_coverage must be between 0 and 1",
            ),
        ];
        checks
            .into_iter()
            .try_for_each(|(valid, message)| require(valid, message))
    }
}

pub fn parse_section<T: DeserializeOwned>(raw: Value, label: &str) -> Result<T> {
    serde_path_to_error::deserialize(raw).map_err(|error| {
        let path = error.path().to_string();
        Error::configuration(format!("invalid {label}: {path}: {}", error.inner()))
    })
}

pub fn parse_config(raw: Value) -> Result<Config> {
    let config: Config = parse_section(raw, "configuration")?;
    config.validate()?;
    Ok(config)
}

pub fn parse_toml(content: &str, origin: &str) -> Result<Value> {
    toml::from_str(content).map_err(|error| Error::configuration(format!("invalid TOML in {origin}: {error}")))
}

pub type Override = (&'static [&'static str], Option<Value>);

const ENVIRONMENT_OVERRIDES: [(&str, &[&str]); 5] = [
    ("MOZARD_TARGET_URL", &["target", "api", "url"]),
    ("MOZARD_MODE", &["audit", "mode"]),
    ("MOZARD_PROFILE", &["audit", "profile"]),
    ("MOZARD_FAIL_ON", &["audit", "fail_on"]),
    ("MOZARD_EXPOSURE", &["audit", "exposure"]),
];

fn section<'a>(raw: &'a mut Value, path: &[&str]) -> Result<&'a mut Map<String, Value>> {
    let mut node = raw;
    for key in path {
        node = node
            .as_object_mut()
            .ok_or_else(|| Error::configuration(format!("cannot override {}", path.join("."))))?
            .entry(*key)
            .or_insert_with(|| Value::Object(Map::new()));
    }
    node.as_object_mut()
        .ok_or_else(|| Error::configuration(format!("cannot override {}", path.join("."))))
}

fn apply(raw: &mut Value, overrides: impl IntoIterator<Item = Override>) -> Result<()> {
    for (path, value) in overrides {
        if let (Some(value), Some((last, parents))) = (value, path.split_last()) {
            section(raw, parents)?.insert((*last).to_owned(), value);
        }
    }
    Ok(())
}

fn environment(variable: &str) -> Option<String> {
    std::env::var(variable).ok().filter(|value| !value.is_empty())
}

pub fn load_config(path: Option<&Path>, overrides: Vec<Override>, extra_hosts: &[String]) -> Result<Config> {
    let mut raw = Value::Object(Map::new());
    if let Some(path) = path {
        let content = std::fs::read_to_string(path).map_err(|error| {
            Error::configuration(format!(
                "cannot read the configuration file {}: {error}",
                path.display()
            ))
        })?;
        raw = parse_toml(&content, &path.display().to_string())?;
    }
    apply(
        &mut raw,
        ENVIRONMENT_OVERRIDES
            .into_iter()
            .map(|(variable, path)| (path, environment(variable).map(Value::String))),
    )?;
    if let Some(hosts) = environment("MOZARD_ALLOWED_HOSTS") {
        let hosts: Vec<Value> = hosts
            .split(',')
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .map(Value::from)
            .collect();
        apply(
            &mut raw,
            [(["scope", "allowed_hosts"].as_slice(), Some(Value::Array(hosts)))],
        )?;
    }
    apply(&mut raw, overrides)?;
    section(&mut raw, &["target"])?;
    if !extra_hosts.is_empty() {
        let known = section(&mut raw, &["scope"])?
            .entry("allowed_hosts")
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| Error::configuration("scope.allowed_hosts must be a list"))?;
        for host in extra_hosts {
            if !known.iter().any(|entry| entry == host) {
                known.push(host.clone().into());
            }
        }
    }
    parse_config(raw)
}
