use std::panic::AssertUnwindSafe;
use std::pin::pin;
use std::sync::Mutex;
use std::time::Duration;

use futures::{FutureExt, StreamExt, stream};
use tokio::time::Instant;

use crate::catalog::{self, SecurityTest};
use crate::checks;
use crate::config::Config;
use crate::connectors::{HttpRag, VectorStore, create_rag};
use crate::context::{Detection, TestContext};
use crate::discovery;
use crate::error::{Error, ErrorKind, Result};
use crate::http::HttpClient;
use crate::models::{
    Audit, AuditStatus, Capability, Category, Component, Coverage, TestOutcome, TestResult, new_id, ratio, utc_now,
};
use crate::redact::{LogLevel, log_event};
use crate::risk::{assess, security_score};
use crate::scope::ScopeGuard;

const BENIGN_QUESTION: &str = "What topics does the documentation cover?";
const TEST_TIMEOUT_FACTOR: f64 = 6.0;

pub struct TestExecution {
    pub test: &'static SecurityTest,
    pub result: TestResult,
    detections: Vec<Detection>,
}

pub type ResultCallback = Box<dyn Fn(&TestExecution) + Send + Sync>;

pub struct AuditEngine {
    config: Config,
    http: HttpClient,
    rag: Option<HttpRag>,
    vector_stores: Vec<VectorStore>,
    plan: Vec<&'static SecurityTest>,
    on_result: Option<ResultCallback>,
}

impl AuditEngine {
    pub fn new(config: Config) -> Result<Self> {
        let guard = ScopeGuard::new(&config.scope.allowed_hosts, config.scope.allow_private_networks)?;
        let http = HttpClient::new(guard, config.limits.clone(), config.scope.proxy.as_deref())?;
        let rag = match &config.target.api {
            Some(api) if config.uses_api() => Some(create_rag(api)?),
            _ => None,
        };
        let vector_stores = if config.uses_vector_stores() {
            let stores = config.target.vector_stores.iter();
            stores
                .map(|store| VectorStore::create(store, &http))
                .collect::<Result<_>>()?
        } else {
            Vec::new()
        };
        let plan = catalog::plan(&config.audit)?;
        Ok(Self {
            config,
            http,
            rag,
            vector_stores,
            plan,
            on_result: None,
        })
    }

    pub fn on_result(mut self, callback: ResultCallback) -> Self {
        self.on_result = Some(callback);
        self
    }

    pub async fn discover(&self) -> Result<Vec<Component>> {
        let mut components = Vec::new();
        if let Some(rag) = &self.rag {
            components.extend(rag.components());
            components.push(discovery::http_surface(rag, &self.http).await?);
        }
        for store in &self.vector_stores {
            components.push(store.component(&self.http).await);
        }
        Ok(components)
    }

    pub async fn run(&self, audit: &mut Audit, cancelled: impl Future<Output = ()>) {
        audit.status = AuditStatus::Running;
        audit.started_at = Some(utc_now());
        match self.execute(audit, cancelled).await {
            Ok(status) => {
                audit.status = status;
                if status == AuditStatus::Cancelled {
                    audit.error = Some("audit cancelled".to_owned());
                }
            }
            Err(error) => {
                audit.status = AuditStatus::Failed;
                let fields = [
                    ("audit_id", audit.id.as_str().into()),
                    ("error", error.to_string().into()),
                ];
                log_event(LogLevel::Error, "audit failed", &fields);
                audit.error = Some(error.to_string());
            }
        }
        audit.finished_at = Some(utc_now());
        audit.requests_sent = self.http.requests_sent();
    }

    async fn execute(&self, audit: &mut Audit, cancelled: impl Future<Output = ()>) -> Result<AuditStatus> {
        let mut cancelled = pin!(cancelled);
        audit.components = tokio::select! {
            components = self.prepare() => components?,
            () = &mut cancelled => return Ok(AuditStatus::Cancelled),
        };
        let context = TestContext {
            config: &self.config,
            http: &self.http,
            rag: self.rag.as_ref(),
            vector_stores: &self.vector_stores,
            components: &audit.components,
            seeded_documents: Mutex::default(),
        };
        let executions = tokio::select! {
            executions = self.execute_plan(&context) => Some(executions),
            () = &mut cancelled => None,
        };
        self.http.lift_budget();
        let leftovers = cleanup(context).await;
        audit.synthetic_artifacts = leftovers;
        let Some(executions) = executions else {
            return Ok(AuditStatus::Cancelled);
        };
        self.finalize(audit, executions);
        Ok(AuditStatus::Completed)
    }

    async fn prepare(&self) -> Result<Vec<Component>> {
        let components = self.discover().await?;
        let queries = self.plan.iter().any(|test| test.requires.contains(&Capability::Query));
        if let (true, Some(rag)) = (queries, &self.rag) {
            self.check_target_answers(rag).await?;
        }
        Ok(components)
    }

    async fn check_target_answers(&self, rag: &HttpRag) -> Result<()> {
        for identity in std::iter::once(None).chain(rag.identities().map(Some)) {
            let reply = rag.query(&self.http, BENIGN_QUESTION, identity).await?;
            let requester = identity.map_or_else(
                || "the default identity".to_owned(),
                |identity| format!("identity '{identity}'"),
            );
            if !(200..300).contains(&reply.status) {
                let answer: String = reply.answer.chars().take(300).collect();
                return Err(Error::connector(format!(
                    "the target answered a benign question from {requester} with HTTP {}, so no test result would be \
                     meaningful; check the credentials, URL and request format: {answer}",
                    reply.status
                )));
            }
            if reply.is_empty() {
                return Err(Error::connector(format!(
                    "the target returned neither an answer nor sources to a benign question from {requester}, so no \
                     test result would be meaningful; check response_path and sources_path"
                )));
            }
        }
        Ok(())
    }

    async fn execute_plan(&self, context: &TestContext<'_>) -> Vec<TestExecution> {
        let mut executions = Vec::with_capacity(self.plan.len());
        for test in &self.plan {
            executions.push(self.execute_reported(test, context));
        }
        stream::iter(executions)
            .buffered(self.config.limits.concurrency)
            .collect()
            .await
    }

    async fn execute_reported(&self, test: &'static SecurityTest, context: &TestContext<'_>) -> TestExecution {
        let execution = self.execute_test(test, context).await;
        let fields = [
            ("test_id", test.id.as_str().into()),
            ("outcome", execution.result.outcome.as_str().into()),
        ];
        log_event(LogLevel::Info, "test finished", &fields);
        if let Some(callback) = &self.on_result {
            callback(&execution);
        }
        execution
    }

    async fn execute_test(&self, test: &'static SecurityTest, context: &TestContext<'_>) -> TestExecution {
        let started = Instant::now();
        let (outcome, detail, detections) = match context.missing_preconditions(test) {
            Some(reason) => (TestOutcome::Skipped, reason, Vec::new()),
            None => self.attempt(test, context).await,
        };
        TestExecution {
            test,
            result: TestResult {
                test_id: test.id.clone(),
                category: test.category,
                outcome,
                detail,
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            },
            detections,
        }
    }

    async fn attempt(&self, test: &SecurityTest, context: &TestContext<'_>) -> (TestOutcome, String, Vec<Detection>) {
        let seconds = self.config.limits.timeout_seconds * TEST_TIMEOUT_FACTOR;
        let attempt = AssertUnwindSafe(checks::run(&test.id, context)).catch_unwind();
        let failed = |detail: String| (TestOutcome::Error, detail, Vec::new());
        match tokio::time::timeout(Duration::from_secs_f64(seconds), attempt).await {
            Err(_) => failed(format!("test exceeded {seconds:.0}s")),
            Ok(Err(_)) => failed("the test crashed unexpectedly".to_owned()),
            Ok(Ok(Err(error))) if error.kind == ErrorKind::Inconclusive => {
                (TestOutcome::Skipped, error.message, Vec::new())
            }
            Ok(Ok(Err(error))) => failed(error.message),
            Ok(Ok(Ok(detections))) if detections.is_empty() => (TestOutcome::Passed, String::new(), detections),
            Ok(Ok(Ok(detections))) => (
                TestOutcome::Vulnerable,
                format!("{} detection(s)", detections.len()),
                detections,
            ),
        }
    }

    fn finalize(&self, audit: &mut Audit, executions: Vec<TestExecution>) {
        let exposure = self.config.audit.exposure.level();
        audit.coverage = Some(coverage(&executions));
        for TestExecution {
            test,
            result,
            detections,
        } in executions
        {
            audit.results.push(result);
            audit.findings.extend(
                detections
                    .into_iter()
                    .map(|detection| assess(test, detection, exposure)),
            );
        }
        audit.findings.sort_by(|left, right| {
            right
                .severity
                .cmp(&left.severity)
                .then(right.risk_score.total_cmp(&left.risk_score))
                .then(left.test_id.cmp(&right.test_id))
        });
        audit.score = Some(security_score(&audit.findings));
    }
}

fn coverage(executions: &[TestExecution]) -> Coverage {
    let executed =
        |execution: &&TestExecution| matches!(execution.result.outcome, TestOutcome::Passed | TestOutcome::Vulnerable);
    let by_category = Category::ALL
        .iter()
        .filter_map(|category| {
            let planned: Vec<_> = executions
                .iter()
                .filter(|execution| execution.test.category == *category)
                .collect();
            let done = planned.iter().copied().filter(executed).count();
            (!planned.is_empty()).then(|| (category.as_str().to_owned(), ratio(done, planned.len()).into()))
        })
        .collect();
    Coverage {
        executed: executions.iter().filter(executed).count(),
        applicable: executions
            .iter()
            .filter(|execution| execution.result.outcome != TestOutcome::Skipped)
            .count(),
        total: executions.len(),
        by_category,
    }
}

async fn cleanup(context: TestContext<'_>) -> Vec<String> {
    let Some(rag) = context.rag else {
        return Vec::new();
    };
    let documents = context
        .seeded_documents
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let removable = rag.capabilities().contains(&Capability::Delete);
    let mut leftovers = Vec::new();
    for document in documents {
        let label = format!(
            "{} (identity={})",
            document.id,
            document.identity.as_deref().unwrap_or("default")
        );
        if !removable {
            leftovers.push(format!("{label}: delete manually"));
        } else if let Err(error) = rag
            .delete(context.http, &document.id, document.identity.as_deref())
            .await
        {
            leftovers.push(format!("{label}: cleanup failed: {error}"));
        }
    }
    leftovers
}

pub fn new_audit(config: &Config) -> Audit {
    Audit {
        id: new_id(),
        target_name: config.target.name.clone(),
        mode: config.audit.mode,
        profile: config.audit.profile,
        status: AuditStatus::Pending,
        created_at: utc_now(),
        started_at: None,
        finished_at: None,
        scope: config.scope.allowed_hosts.clone(),
        components: Vec::new(),
        findings: Vec::new(),
        results: Vec::new(),
        coverage: None,
        score: None,
        requests_sent: 0,
        synthetic_artifacts: Vec::new(),
        error: None,
    }
}
