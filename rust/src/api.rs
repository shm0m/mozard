use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::FutureExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{Semaphore, oneshot, watch};
use tokio::time::Instant;

use crate::VERSION;
use crate::catalog;
use crate::config::{Config, parse_config};
use crate::connectors::{RAG_CONNECTORS, VECTOR_CONNECTORS};
use crate::engine::{AuditEngine, new_audit};
use crate::error::{Error, ErrorKind, Result};
use crate::history::History;
use crate::models::{Audit, AuditMode, AuditStatus, Finding, Profile, Severity};
use crate::redact::{LogLevel, log_event};
use crate::report::{Report, ReportFormat};
use crate::scope::HostRule;

const MIN_KEY_LENGTH: usize = 24;
const MAX_TRACKED_CLIENTS: usize = 10_000;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const SECRET_PREFIX: &str = "MOZARD_SECRET_";
const DEFAULT_DATABASE: &str = "sqlite:///mozard.db";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Viewer,
    Auditor,
}

struct ApiKey {
    digest: [u8; 32],
    role: Role,
}

pub struct ApiSettings {
    keys: Vec<ApiKey>,
    allowed_targets: Vec<HostRule>,
    allow_private_networks: bool,
    pub database_url: String,
    max_concurrent_audits: usize,
    max_queued_audits: usize,
    rate_limit_per_minute: usize,
}

impl ApiSettings {
    pub fn new(variable: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let list = |name: &str| -> Vec<String> {
            variable(name)
                .unwrap_or_default()
                .split(',')
                .map(|item| item.trim().to_owned())
                .filter(|item| !item.is_empty())
                .collect()
        };
        let count = |name: &str, default: usize| match variable(name) {
            None => Ok(default),
            Some(raw) => raw
                .parse()
                .ok()
                .filter(|value| *value > 0)
                .ok_or_else(|| Error::configuration(format!("{name} must be a positive integer"))),
        };
        let keys = list("MOZARD_API_KEYS")
            .iter()
            .map(|entry| parse_key(entry))
            .collect::<Result<Vec<_>>>()?;
        if keys.is_empty() {
            return Err(Error::configuration(
                "MOZARD_API_KEYS is empty: the API refuses to start without authentication",
            ));
        }
        let targets = list("MOZARD_ALLOWED_TARGETS");
        if targets.is_empty() {
            return Err(Error::configuration(
                "MOZARD_ALLOWED_TARGETS must list the hosts the API may audit",
            ));
        }
        Ok(Self {
            keys,
            allowed_targets: targets
                .iter()
                .map(|target| HostRule::parse(target))
                .collect::<Result<_>>()?,
            allow_private_networks: variable("MOZARD_ALLOW_PRIVATE")
                .is_some_and(|value| value.eq_ignore_ascii_case("true")),
            database_url: variable("MOZARD_DATABASE_URL").unwrap_or_else(|| DEFAULT_DATABASE.to_owned()),
            max_concurrent_audits: count("MOZARD_MAX_CONCURRENT_AUDITS", 2)?,
            max_queued_audits: count("MOZARD_MAX_QUEUED_AUDITS", 50)?,
            rate_limit_per_minute: count("MOZARD_RATE_LIMIT_PER_MINUTE", 120)?,
        })
    }
}

fn parse_key(entry: &str) -> Result<ApiKey> {
    let (role, key) = match entry.split_once(':') {
        Some(("viewer", key)) => (Role::Viewer, key),
        Some(("auditor", key)) => (Role::Auditor, key),
        _ => {
            return Err(Error::configuration(
                "MOZARD_API_KEYS entries must look like 'auditor:<key>' or 'viewer:<key>'",
            ));
        }
    };
    if key.chars().count() < MIN_KEY_LENGTH {
        return Err(Error::configuration(format!(
            "API keys must contain at least {MIN_KEY_LENGTH} characters"
        )));
    }
    Ok(ApiKey {
        digest: Sha256::digest(key).into(),
        role,
    })
}

fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct RunningAudit {
    cancel: Option<oneshot::Sender<()>>,
    finished: watch::Receiver<bool>,
}

pub struct Service {
    settings: ApiSettings,
    history: History,
    slots: Semaphore,
    running: Mutex<HashMap<String, RunningAudit>>,
    hits: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Service {
    pub async fn start(settings: ApiSettings) -> Result<Arc<Self>> {
        let history = History::open(&settings.database_url).await?;
        let interrupted = history.fail_interrupted().await?;
        if interrupted > 0 {
            let fields = [("count", interrupted.into())];
            log_event(LogLevel::Warning, "interrupted audits marked as failed", &fields);
        }
        Ok(Arc::new(Self {
            slots: Semaphore::new(settings.max_concurrent_audits),
            settings,
            history,
            running: Mutex::default(),
            hits: Mutex::default(),
        }))
    }

    fn limit(&self, client: String) -> Result<()> {
        let now = Instant::now();
        let recent = |hit: &Instant| now.duration_since(*hit) <= RATE_WINDOW;
        let mut clients = guard(&self.hits);
        if clients.len() > MAX_TRACKED_CLIENTS {
            clients.retain(|_, hits| hits.back().is_some_and(recent));
        }
        let hits = clients.entry(client).or_default();
        while hits.front().is_some_and(|hit| !recent(hit)) {
            hits.pop_front();
        }
        if hits.len() >= self.settings.rate_limit_per_minute {
            return Err(Error::new(ErrorKind::RateLimited, "rate limit exceeded"));
        }
        hits.push_back(now);
        Ok(())
    }

    fn authenticate(&self, headers: &HeaderMap) -> Result<&ApiKey> {
        let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or("");
        let candidate = match text("x-api-key") {
            "" => text("authorization").trim_start_matches("Bearer "),
            key => key,
        };
        let candidate = candidate.trim();
        if candidate.is_empty() {
            return Err(Error::new(ErrorKind::Unauthenticated, "missing API key"));
        }
        let digest: [u8; 32] = Sha256::digest(candidate).into();
        let mut keys = self.settings.keys.iter();
        keys.find(|key| bool::from(key.digest.ct_eq(&digest)))
            .ok_or_else(|| Error::new(ErrorKind::Unauthenticated, "invalid API key"))
    }

    fn authorized(&self, requested: &str) -> Result<bool> {
        let requested = HostRule::parse(requested)?;
        let mut rules = self.settings.allowed_targets.iter();
        Ok(rules
            .any(|rule| *rule == requested || matches!(&requested, HostRule::Exact(host) if rule.matches_host(host))))
    }

    fn validate(&self, config: &Config) -> Result<()> {
        let mut unauthorized = Vec::new();
        for host in &config.scope.allowed_hosts {
            if !self.authorized(host)? {
                unauthorized.push(host.as_str());
            }
        }
        if !unauthorized.is_empty() {
            return Err(Error::scope(format!(
                "hosts outside the server allowlist: {}",
                unauthorized.join(", ")
            )));
        }
        if config.scope.proxy.is_some() {
            return Err(Error::scope("an outbound proxy cannot be set through the API"));
        }
        if config.scope.allow_private_networks && !self.settings.allow_private_networks {
            return Err(Error::scope("private network targets are disabled on this server"));
        }
        let mut variables = config.auth_configs().filter_map(|auth| auth.token_env.as_deref());
        if variables.any(|variable| !variable.starts_with(SECRET_PREFIX)) {
            return Err(Error::configuration(format!(
                "token_env must start with {SECRET_PREFIX} when submitted through the API"
            )));
        }
        Ok(())
    }

    async fn submit(self: Arc<Self>, config: Config) -> Result<Audit> {
        self.validate(&config)?;
        let audit = new_audit(&config);
        let engine = AuditEngine::new(config)?;
        let (cancel, cancelled) = oneshot::channel();
        let (finished, watcher) = watch::channel(false);
        {
            let mut running = guard(&self.running);
            if running.len() >= self.settings.max_queued_audits {
                return Err(Error::new(ErrorKind::RateLimited, "too many audits are already queued"));
            }
            let entry = RunningAudit {
                cancel: Some(cancel),
                finished: watcher,
            };
            running.insert(audit.id.clone(), entry);
        }
        if let Err(error) = self.history.save(&audit).await {
            guard(&self.running).remove(&audit.id);
            return Err(error);
        }
        let fields = [
            ("audit_id", audit.id.as_str().into()),
            ("target", audit.target_name.as_str().into()),
        ];
        log_event(LogLevel::Info, "audit submitted", &fields);
        let service = Arc::clone(&self);
        let submitted = audit.clone();
        tokio::spawn(async move {
            service.execute(engine, audit, cancelled).await;
            finished.send_replace(true);
        });
        Ok(submitted)
    }

    async fn execute(&self, engine: AuditEngine, mut audit: Audit, cancelled: oneshot::Receiver<()>) {
        let mut cancelled = cancelled.map(|_| ());
        tokio::select! {
            _slot = self.slots.acquire() => {
                audit.status = AuditStatus::Running;
                self.record(&audit).await;
                engine.run(&mut audit, &mut cancelled).await;
            }
            () = &mut cancelled => {
                audit.status = AuditStatus::Cancelled;
                audit.error = Some("audit cancelled".to_owned());
            }
        }
        self.record(&audit).await;
        guard(&self.running).remove(&audit.id);
        let fields = [
            ("audit_id", audit.id.as_str().into()),
            ("status", audit.status.as_str().into()),
        ];
        log_event(LogLevel::Info, "audit finished", &fields);
    }

    async fn record(&self, audit: &Audit) {
        if let Err(error) = self.history.save(audit).await {
            let fields = [
                ("audit_id", audit.id.as_str().into()),
                ("error", error.to_string().into()),
            ];
            log_event(LogLevel::Error, "cannot store the audit", &fields);
        }
    }

    fn request_cancellation(&self, id: &str) -> Option<watch::Receiver<bool>> {
        let mut running = guard(&self.running);
        let entry = running.get_mut(id)?;
        if let Some(cancel) = entry.cancel.take() {
            cancel.send(()).ok();
        }
        Some(entry.finished.clone())
    }

    async fn cancel(&self, id: &str) -> Result<Audit> {
        if let Some(mut finished) = self.request_cancellation(id) {
            finished.wait_for(|finished| *finished).await.ok();
            return self.history.get(id).await;
        }
        let audit = self.history.get(id).await?;
        let reason = match audit.status {
            AuditStatus::Pending | AuditStatus::Running => {
                format!("audit {id} is not running on this server instance")
            }
            status => format!("audit {id} is already {status}"),
        };
        Err(Error::new(ErrorKind::Conflict, reason))
    }

    pub async fn shutdown(&self) {
        let ids: Vec<String> = guard(&self.running).keys().cloned().collect();
        let finishing: Vec<_> = ids.iter().filter_map(|id| self.request_cancellation(id)).collect();
        for mut finished in finishing {
            finished.wait_for(|finished| *finished).await.ok();
        }
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, code) = match self.kind {
            ErrorKind::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated"),
            ErrorKind::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
            ErrorKind::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            ErrorKind::Conflict => (StatusCode::CONFLICT, "conflict"),
            ErrorKind::Scope => (StatusCode::UNPROCESSABLE_ENTITY, "scope_violation"),
            ErrorKind::Configuration => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_configuration"),
            ErrorKind::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            ErrorKind::Connector | ErrorKind::Budget | ErrorKind::Inconclusive | ErrorKind::Storage => {
                log_event(LogLevel::Error, "internal error", &[("error", self.message.into())]);
                return failure(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", "internal error");
            }
        };
        let mut response = failure(status, code, &self.message);
        if status == StatusCode::TOO_MANY_REQUESTS {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        }
        response
    }
}

fn failure(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({"error": {"code": code, "message": message}}))).into_response()
}

struct InvalidRequest(String);

impl IntoResponse for InvalidRequest {
    fn into_response(self) -> Response {
        failure(StatusCode::UNPROCESSABLE_ENTITY, "invalid_request", &self.0)
    }
}

impl From<QueryRejection> for InvalidRequest {
    fn from(rejection: QueryRejection) -> Self {
        Self(rejection.body_text())
    }
}

struct Viewer(Role);
struct Auditor;

impl FromRequestParts<Arc<Service>> for Viewer {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, service: &Arc<Service>) -> Result<Self> {
        let client = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map_or_else(|| "unknown".to_owned(), |client| client.ip().to_string());
        service.limit(format!("ip:{client}"))?;
        let key = service.authenticate(&parts.headers)?;
        service.limit(format!("key:{:x?}", key.digest))?;
        Ok(Self(key.role))
    }
}

impl FromRequestParts<Arc<Service>> for Auditor {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, service: &Arc<Service>) -> Result<Self> {
        match Viewer::from_request_parts(parts, service).await? {
            Viewer(Role::Auditor) => Ok(Self),
            Viewer(Role::Viewer) => Err(Error::new(
                ErrorKind::Forbidden,
                "this operation requires the auditor role",
            )),
        }
    }
}

#[derive(Serialize)]
struct AuditSummary {
    id: String,
    target_name: String,
    mode: AuditMode,
    profile: Profile,
    status: AuditStatus,
    score: Option<i64>,
    finding_count: usize,
    error: Option<String>,
}

impl From<Audit> for AuditSummary {
    fn from(audit: Audit) -> Self {
        Self {
            score: audit.score.map(|score| score.value),
            finding_count: audit.findings.len(),
            id: audit.id,
            target_name: audit.target_name,
            mode: audit.mode,
            profile: audit.profile,
            status: audit.status,
            error: audit.error,
        }
    }
}

#[derive(Serialize)]
struct Page<T> {
    items: Vec<T>,
    total: usize,
    limit: u32,
    offset: u32,
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<u32>,
    #[serde(default)]
    offset: u32,
    target: Option<String>,
    severity: Option<Severity>,
}

impl ListQuery {
    fn limit(&self, default: u32) -> std::result::Result<u32, InvalidRequest> {
        Some(self.limit.unwrap_or(default))
            .filter(|limit| (1..=100).contains(limit))
            .ok_or_else(|| InvalidRequest("limit must be between 1 and 100".to_owned()))
    }
}

#[derive(Deserialize)]
struct ReportQuery {
    #[serde(default = "json_format")]
    format: ReportFormat,
    baseline: Option<String>,
}

fn json_format() -> ReportFormat {
    ReportFormat::Json
}

type Api = State<Arc<Service>>;
type Reply<T> = std::result::Result<T, Response>;

fn valid_id(id: &str) -> Reply<()> {
    let valid = id.len() == 32 && id.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    valid
        .then_some(())
        .ok_or_else(|| InvalidRequest("an audit identifier has 32 hexadecimal digits".to_owned()).into_response())
}

fn refused(error: impl IntoResponse) -> Response {
    error.into_response()
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok", "version": VERSION}))
}

async fn create_audit(
    _: Auditor,
    State(service): Api,
    body: std::result::Result<Json<Value>, JsonRejection>,
) -> Reply<(StatusCode, Json<AuditSummary>)> {
    let Json(raw) = body.map_err(|rejection| refused(InvalidRequest(rejection.body_text())))?;
    let config = parse_config(raw).map_err(|error| refused(InvalidRequest(error.message)))?;
    let audit = service.submit(config).await.map_err(refused)?;
    Ok((StatusCode::ACCEPTED, Json(audit.into())))
}

async fn list_audits(
    _: Viewer,
    State(service): Api,
    query: std::result::Result<Query<ListQuery>, QueryRejection>,
) -> Reply<Json<Page<AuditSummary>>> {
    let Query(query) = query.map_err(|rejection| refused(InvalidRequest::from(rejection)))?;
    let limit = query.limit(20).map_err(refused)?;
    let listed = service.history.list(limit, query.offset, query.target.as_deref()).await;
    let (audits, total) = listed.map_err(refused)?;
    Ok(Json(Page {
        items: audits.into_iter().map(AuditSummary::from).collect(),
        total: usize::try_from(total).unwrap_or_default(),
        limit,
        offset: query.offset,
    }))
}

async fn get_audit(_: Viewer, State(service): Api, Path(id): Path<String>) -> Reply<Json<Audit>> {
    valid_id(&id)?;
    service.history.get(&id).await.map(Json).map_err(refused)
}

async fn cancel_audit(
    _: Auditor,
    State(service): Api,
    Path(id): Path<String>,
) -> Reply<(StatusCode, Json<AuditSummary>)> {
    valid_id(&id)?;
    let audit = service.cancel(&id).await.map_err(refused)?;
    Ok((StatusCode::ACCEPTED, Json(audit.into())))
}

async fn list_findings(
    _: Viewer,
    State(service): Api,
    Path(id): Path<String>,
    query: std::result::Result<Query<ListQuery>, QueryRejection>,
) -> Reply<Json<Page<Finding>>> {
    valid_id(&id)?;
    let Query(query) = query.map_err(|rejection| refused(InvalidRequest::from(rejection)))?;
    let limit = query.limit(50).map_err(refused)?;
    let mut findings = service.history.get(&id).await.map_err(refused)?.findings;
    findings.retain(|finding| query.severity.is_none_or(|severity| finding.severity == severity));
    let total = findings.len();
    let page = findings.into_iter().skip(query.offset as usize).take(limit as usize);
    Ok(Json(Page {
        items: page.collect(),
        total,
        limit,
        offset: query.offset,
    }))
}

async fn get_report(
    _: Viewer,
    State(service): Api,
    Path(id): Path<String>,
    query: std::result::Result<Query<ReportQuery>, QueryRejection>,
) -> Reply<Response> {
    valid_id(&id)?;
    let Query(ReportQuery { format, baseline }) =
        query.map_err(|rejection| refused(InvalidRequest::from(rejection)))?;
    let audit = service.history.get(&id).await.map_err(refused)?;
    let previous = match baseline {
        Some(baseline) => {
            valid_id(&baseline)?;
            Some(service.history.get(&baseline).await.map_err(refused)?)
        }
        None => service.history.previous_completed(&audit).await.map_err(refused)?,
    };
    let points = service.history.points(&audit.target_name).await.map_err(refused)?;
    let content = Report::new(audit, previous.as_ref(), points)
        .render(format)
        .map_err(refused)?;
    let mut response = ([(header::CONTENT_TYPE, format.media_type())], content).into_response();
    if format == ReportFormat::Pdf {
        let disposition = format!("attachment; filename=\"mozard-{id}.pdf\"");
        if let Ok(value) = HeaderValue::from_str(&disposition) {
            response.headers_mut().insert(header::CONTENT_DISPOSITION, value);
        }
    }
    Ok(response)
}

pub fn connector_rows() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    let family = |family, rows: &'static [(&'static str, &'static str)]| {
        rows.iter()
            .map(move |(name, description)| (family, *name, *description))
    };
    family("rag", &RAG_CONNECTORS).chain(family("vector_store", &VECTOR_CONNECTORS))
}

pub fn connector_list() -> Value {
    connector_rows()
        .map(|(family, name, description)| json!({"family": family, "name": name, "description": description}))
        .collect()
}

pub fn test_list() -> Value {
    catalog::all()
        .iter()
        .map(|test| {
            let mut modes: Vec<&str> = test.modes.iter().map(|mode| mode.as_str()).collect();
            let mut requires: Vec<&str> = test.requires.iter().map(|capability| capability.as_str()).collect();
            modes.sort_unstable();
            requires.sort_unstable();
            json!({
                "id": test.id,
                "name": test.name,
                "category": test.category,
                "quick": test.quick,
                "writes": test.writes,
                "modes": modes,
                "requires": requires,
                "description": test.description,
            })
        })
        .collect()
}

async fn observe(request: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = request.method().to_string();
    let path = request.uri().path().to_owned();
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let fields = [
        ("method", method.into()),
        ("path", path.into()),
        ("status", response.status().as_u16().into()),
        ("duration_ms", elapsed.into()),
    ];
    log_event(LogLevel::Info, "request", &fields);
    response
}

pub fn router(service: Arc<Service>) -> Router {
    Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/audits", post(create_audit).get(list_audits))
        .route("/api/v1/audits/{audit_id}", get(get_audit))
        .route("/api/v1/audits/{audit_id}/cancel", post(cancel_audit))
        .route("/api/v1/audits/{audit_id}/findings", get(list_findings))
        .route("/api/v1/audits/{audit_id}/report", get(get_report))
        .route("/api/v1/connectors", get(|_: Viewer| async { Json(connector_list()) }))
        .route("/api/v1/tests", get(|_: Viewer| async { Json(test_list()) }))
        .fallback(|| async { failure(StatusCode::NOT_FOUND, "not_found", "unknown route") })
        .layer(middleware::from_fn(observe))
        .with_state(service)
}
