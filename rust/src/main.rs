use std::io::IsTerminal;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use mozard::api::{ApiSettings, Service, connector_list, connector_rows, router, test_list};
use mozard::catalog;
use mozard::config::{Config, load_config};
use mozard::engine::{AuditEngine, ResultCallback, new_audit};
use mozard::error::{Error, Result};
use mozard::history::History;
use mozard::models::{Audit, AuditMode, AuditStatus, Coverage, Profile, Severity, TestOutcome, percent};
use mozard::openapi::{InferredApi, infer_api};
use mozard::redact::{LogLevel, configure_logging};
use mozard::report::{Report, ReportFormat, load_audit};
use mozard::scope::{authorized_hosts, host_of};
use mozard::starter::{read_schema, starter_config};
use serde_json::{Value, json};
use url::Url;

const EXIT_FINDINGS: u8 = 1;
const EXIT_FAILURE: u8 = 3;
const EXIT_CANCELLED: u8 = 130;
const DEFAULT_CONFIG: &str = "mozard.toml";
const DEFAULT_DATABASE: &str = "sqlite:///.mozard/history.db";
const DEFAULT_TARGET: &str = "http://localhost:8000/query";
const RED: &str = "31";
const GREEN: &str = "32";
const YELLOW: &str = "33";
const BOLD: &str = "1";

#[derive(Parser)]
#[command(name = "mozard", version, about = "MOZARD - Universal RAG Security Scanner")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = "Write a starter configuration, optionally inferred from an OpenAPI 3 document")]
    Init(InitArgs),
    #[command(about = "List the components of the target without running any test")]
    Discover(DiscoverArgs),
    #[command(about = "Audit the target and write the reports")]
    Scan(ScanArgs),
    #[command(about = "Render reports again from the history or from a JSON file")]
    Report(ReportArgs),
    #[command(about = "List the available connectors")]
    Connectors(JsonArgs),
    #[command(about = "List the security tests")]
    Tests(JsonArgs),
    #[command(about = "Start the REST API")]
    Serve(ServeArgs),
    #[command(about = "Print the version")]
    Version,
}

#[derive(Args)]
struct JsonArgs {
    #[arg(long, help = "Machine-readable JSON output on stdout")]
    json: bool,
}

#[derive(Args)]
struct DatabaseArgs {
    #[arg(
        long = "db",
        env = "MOZARD_DATABASE_URL",
        hide_env_values = true,
        help = "URL of the audit history"
    )]
    database: Option<String>,
}

#[derive(Args)]
struct TargetArgs {
    #[arg(long, short, help = "Path to mozard.toml")]
    config: Option<PathBuf>,
    #[arg(long, short, help = "RAG API URL; authorizes its host")]
    target: Option<String>,
    #[arg(long, short)]
    mode: Option<AuditMode>,
    #[arg(long, help = "Authorize destinations on private networks")]
    allow_private: bool,
}

#[derive(Args)]
struct InitArgs {
    #[arg(long, short, help = "RAG API URL to audit")]
    target: Option<String>,
    #[arg(long, help = "OpenAPI 3 JSON document (URL or file) used to infer the API format")]
    openapi: Option<String>,
    #[arg(long, help = "Test identity to declare; repeat it to unlock isolation tests")]
    identity: Vec<String>,
    #[arg(long, short, default_value = DEFAULT_CONFIG)]
    output: PathBuf,
    #[arg(long)]
    allow_private: bool,
    #[arg(long, help = "Overwrite an existing file")]
    force: bool,
}

#[derive(Args)]
struct DiscoverArgs {
    #[command(flatten)]
    target: TargetArgs,
    #[command(flatten)]
    output: JsonArgs,
}

#[derive(Args)]
struct ScanArgs {
    #[command(flatten)]
    target: TargetArgs,
    #[arg(long, short)]
    profile: Option<Profile>,
    #[arg(long, help = "Exit 1 at or above this severity")]
    fail_on: Option<Severity>,
    #[arg(long, help = "Exit 1 when findings are new")]
    fail_on_new: bool,
    #[arg(long = "format", short)]
    formats: Vec<ReportFormat>,
    #[arg(long, short, default_value = "mozard-reports")]
    output_dir: PathBuf,
    #[arg(long, help = "Previous JSON report to compare")]
    baseline: Option<PathBuf>,
    #[command(flatten)]
    history: DatabaseArgs,
    #[arg(long, help = "Do not store the audit")]
    no_history: bool,
    #[command(flatten)]
    output: JsonArgs,
}

#[derive(Args)]
struct ReportArgs {
    #[arg(
        help = "Audit identifier from the history",
        required_unless_present = "input",
        conflicts_with = "input"
    )]
    audit_id: Option<String>,
    #[arg(long, short, help = "Audit or report JSON file")]
    input: Option<PathBuf>,
    #[arg(long = "format", short)]
    formats: Vec<ReportFormat>,
    #[arg(long, short, default_value = "mozard-reports")]
    output_dir: PathBuf,
    #[arg(long, help = "Audit identifier to compare with")]
    baseline: Option<String>,
    #[command(flatten)]
    history: DatabaseArgs,
}

#[derive(Args)]
struct ServeArgs {
    #[arg(long, default_value = "127.0.0.1")]
    host: IpAddr,
    #[arg(long, default_value_t = 8080, value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,
}

fn styled(text: &str, style: &str, terminal: bool) -> String {
    if terminal {
        format!("\x1b[{style}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}

fn say(text: &str, style: &str) {
    println!("{}", styled(text, style, std::io::stdout().is_terminal()));
}

fn note(text: &str, style: &str) {
    eprintln!("{}", styled(text, style, std::io::stderr().is_terminal()));
}

fn say_json(document: &Value) {
    println!("{document:#}");
}

fn or_default(formats: Vec<ReportFormat>, default: &[ReportFormat]) -> Vec<ReportFormat> {
    if formats.is_empty() { default.to_vec() } else { formats }
}

fn storage(action: &str, path: &Path, error: &std::io::Error) -> Error {
    Error::configuration(format!("cannot {action} {}: {error}", path.display()))
}

impl TargetArgs {
    fn load(&self, profile: Option<Profile>, fail_on: Option<Severity>) -> Result<Config> {
        let default = Path::new(DEFAULT_CONFIG);
        let path = self.config.as_deref().or_else(|| default.exists().then_some(default));
        let overrides = vec![
            (
                ["target", "api", "url"].as_slice(),
                self.target.as_deref().map(Value::from),
            ),
            (&["audit", "mode"], self.mode.map(|mode| mode.as_str().into())),
            (&["audit", "profile"], profile.map(|profile| profile.as_str().into())),
            (&["audit", "fail_on"], fail_on.map(|severity| severity.as_str().into())),
        ];
        let hosts = match &self.target {
            Some(target) => authorized_hosts(
                &host_of(target).ok_or_else(|| Error::configuration(format!("{target} is not an absolute URL")))?,
            ),
            None => Vec::new(),
        };
        let mut config = load_config(path, overrides, &hosts)?;
        config.scope.allow_private_networks |= self.allow_private;
        Ok(config)
    }
}

impl DatabaseArgs {
    async fn open(&self) -> Result<History> {
        let url = self.database.as_deref().unwrap_or(DEFAULT_DATABASE);
        if url == DEFAULT_DATABASE {
            let folder = Path::new(".mozard");
            std::fs::create_dir_all(folder).map_err(|error| storage("create", folder, &error))?;
        }
        History::open(url).await
    }
}

async fn init(arguments: InitArgs) -> Result<ExitCode> {
    let output = &arguments.output;
    if output.exists() && !arguments.force {
        return Err(Error::configuration(format!(
            "{} already exists; use --force to overwrite",
            output.display()
        )));
    }
    let (inferred, identities) = match &arguments.openapi {
        Some(source) => {
            let target = match (&arguments.target, Url::parse(source)) {
                (Some(target), _) => target.clone(),
                (None, Ok(source)) if source.has_host() => source.origin().ascii_serialization(),
                (None, _) => {
                    return Err(Error::configuration("--target is required when --openapi is a file"));
                }
            };
            let schema = read_schema(source, arguments.allow_private).await?;
            let inferred = infer_api(&schema, &target, !arguments.identity.is_empty())?;
            (inferred, arguments.identity)
        }
        None => {
            let identities = if arguments.identity.is_empty() {
                vec!["tenant-a".to_owned(), "tenant-b".to_owned()]
            } else {
                arguments.identity
            };
            (generic_api(arguments.target), identities)
        }
    };
    let content = starter_config(&inferred, &identities, arguments.allow_private)?;
    std::fs::write(output, content).map_err(|error| storage("write", output, &error))?;
    println!(
        "created {} for {}; set the token environment variables before scanning",
        output.display(),
        inferred.url
    );
    if !inferred.alternatives.is_empty() {
        println!(
            "other candidates, selectable with --target: {}",
            inferred.alternatives.join(", ")
        );
    }
    for warning in &inferred.warnings {
        say(&format!("  to review: {warning}"), YELLOW);
    }
    Ok(ExitCode::SUCCESS)
}

fn generic_api(target: Option<String>) -> InferredApi {
    let object = |value: Value| match value {
        Value::Object(entries) => entries,
        _ => serde_json::Map::new(),
    };
    InferredApi {
        url: target.unwrap_or_else(|| DEFAULT_TARGET.to_owned()),
        options: object(json!({
            "method": "POST",
            "request_template": {"question": "{prompt}", "user": "{identity}"},
            "response_path": "answer",
            "sources_path": "sources",
        })),
        auth: object(json!({"type": "bearer"})),
        alternatives: Vec::new(),
        warnings: Vec::new(),
    }
}

async fn discover(arguments: DiscoverArgs) -> Result<ExitCode> {
    let components = AuditEngine::new(arguments.target.load(None, None)?)?.discover().await?;
    if arguments.output.json {
        say_json(&json!(components));
        return Ok(ExitCode::SUCCESS);
    }
    for component in components {
        let details: Vec<String> = component
            .details
            .iter()
            .filter(|(key, _)| *key != "shingles")
            .map(|(key, value)| format!("{key}={}", value.as_str().unwrap_or_default()))
            .collect();
        println!(
            "{:<18} {:<40} {:<16} {}",
            component.kind,
            component.name,
            component.provider,
            details.join(", ")
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn progress() -> ResultCallback {
    Box::new(|execution| {
        let result = &execution.result;
        let style = match result.outcome {
            TestOutcome::Vulnerable => RED,
            TestOutcome::Error => YELLOW,
            TestOutcome::Passed => GREEN,
            TestOutcome::Skipped => "0",
        };
        note(
            &format!(
                "  {:<10} {:<10} {}",
                result.test_id, result.outcome, execution.test.name
            ),
            style,
        );
    })
}

fn completed_baseline(path: &Path) -> Result<Audit> {
    let audit = load_audit(path)?;
    if audit.status != AuditStatus::Completed {
        return Err(Error::configuration(format!(
            "the baseline {} is an audit that did not complete",
            path.display()
        )));
    }
    Ok(audit)
}

fn write_reports(report: &Report, formats: &[ReportFormat], folder: &Path) -> Result<Vec<String>> {
    std::fs::create_dir_all(folder).map_err(|error| storage("create", folder, &error))?;
    formats
        .iter()
        .map(|format| {
            let path = folder.join(format!("mozard-{}.{}", report.audit.id, format.extension()));
            std::fs::write(&path, report.render(*format)?).map_err(|error| storage("write", &path, &error))?;
            Ok(path.display().to_string())
        })
        .collect()
}

async fn scan(arguments: ScanArgs) -> Result<ExitCode> {
    let as_json = arguments.output.json;
    let config = arguments.target.load(arguments.profile, arguments.fail_on)?;
    let history = if arguments.no_history {
        None
    } else {
        Some(arguments.history.open().await?)
    };
    let reference = arguments.baseline.as_deref().map(completed_baseline).transpose()?;
    let (fail_on, min_coverage) = (config.audit.fail_on, config.audit.min_coverage);
    let mut audit = new_audit(&config);
    let mut engine = AuditEngine::new(config)?;
    if !as_json {
        engine = engine.on_result(progress());
        let version = mozard::VERSION;
        note(
            &format!(
                "MOZARD {version} scanning {} ({}, {})",
                audit.target_name, audit.mode, audit.profile
            ),
            BOLD,
        );
    }
    let interrupted = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    engine.run(&mut audit, interrupted).await;
    let previous = match (&reference, &history) {
        (None, Some(history)) => history.previous_completed(&audit).await?,
        _ => reference,
    };
    if arguments.fail_on_new && previous.is_none() {
        note("warning: --fail-on-new has no previous audit to compare with", YELLOW);
    }
    let points = match &history {
        Some(history) => {
            history.save(&audit).await?;
            history.points(&audit.target_name).await?
        }
        None => Vec::new(),
    };
    let report = Report::new(audit, previous.as_ref(), points);
    let formats = or_default(arguments.formats, &[ReportFormat::Json, ReportFormat::Html]);
    let written = write_reports(&report, &formats, &arguments.output_dir)?;
    let code = scan_exit_code(&report, fail_on, arguments.fail_on_new, min_coverage);
    if as_json {
        say_json(&scan_document(&report, &written, code));
    } else {
        print_summary(&report, &written);
    }
    Ok(ExitCode::from(code))
}

fn scan_exit_code(report: &Report, fail_on: Option<Severity>, fail_on_new: bool, min_coverage: f64) -> u8 {
    let audit = &report.audit;
    let covered = audit
        .coverage
        .as_ref()
        .is_some_and(|coverage| coverage.executed > 0 && coverage.ratio() >= min_coverage);
    let severe = fail_on.is_some_and(|limit| audit.findings.iter().any(|finding| finding.severity >= limit));
    let regressed = fail_on_new
        && report
            .comparison
            .as_ref()
            .is_some_and(|comparison| !comparison.new.is_empty());
    match audit.status {
        AuditStatus::Cancelled => EXIT_CANCELLED,
        AuditStatus::Completed if covered => u8::from(severe || regressed) * EXIT_FINDINGS,
        _ => EXIT_FAILURE,
    }
}

fn scan_document(report: &Report, written: &[String], code: u8) -> Value {
    let audit = &report.audit;
    let findings: Vec<Value> = audit
        .findings
        .iter()
        .map(|finding| {
            json!({
                "test_id": finding.test_id,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "component": finding.affected_component,
                "fingerprint": finding.fingerprint(),
            })
        })
        .collect();
    let new_findings = report.comparison.as_ref().map(|comparison| {
        let fingerprints = comparison.new.iter().map(|finding| finding.fingerprint.as_str());
        fingerprints.collect::<Vec<_>>()
    });
    json!({
        "audit_id": audit.id,
        "status": audit.status,
        "error": audit.error,
        "score": audit.score,
        "findings": findings,
        "new_findings": new_findings,
        "reports": written,
        "exit_code": code,
    })
}

fn print_summary(report: &Report, written: &[String]) {
    let audit = &report.audit;
    println!();
    if let Some(error) = &audit.error {
        say(&format!("audit {}: {error}", audit.status), RED);
    }
    let score = audit.score.as_ref().map_or_else(
        || "n/a".to_owned(),
        |score| format!("{}/100 ({})", score.value, score.grade),
    );
    let coverage = audit
        .coverage
        .as_ref()
        .map(Coverage::ratio)
        .map_or_else(|| "n/a".to_owned(), percent);
    say(
        &format!(
            "Audit {}  status={}  score={score}  coverage={coverage}  requests={}",
            audit.id, audit.status, audit.requests_sent
        ),
        BOLD,
    );
    for finding in &audit.findings {
        println!(
            "  [{:<13}] {} {} ({}) - {}",
            finding.severity.as_str().to_uppercase(),
            finding.test_id,
            finding.title,
            finding.confidence,
            finding.affected_component
        );
    }
    for result in audit
        .results
        .iter()
        .filter(|result| result.outcome == TestOutcome::Error)
    {
        say(&format!("  not tested: {} {}", result.test_id, result.detail), YELLOW);
    }
    if let Some(comparison) = &report.comparison {
        println!("Compared with {}: {}", comparison.baseline_id, comparison.summary());
    }
    for artifact in &audit.synthetic_artifacts {
        say(&format!("  manual cleanup required: {artifact}"), YELLOW);
    }
    for path in written {
        println!("report: {path}");
    }
}

async fn report(arguments: ReportArgs) -> Result<ExitCode> {
    let needs_history = arguments.audit_id.is_some() || arguments.baseline.is_some();
    let history = if needs_history {
        Some(arguments.history.open().await?)
    } else {
        None
    };
    let audit = match (&arguments.audit_id, &arguments.input, &history) {
        (Some(id), _, Some(history)) => history.get(id).await?,
        (_, Some(path), _) => load_audit(path)?,
        _ => return Err(Error::configuration("provide either an audit identifier or --input")),
    };
    let (baseline, points) = match &history {
        Some(history) => {
            let baseline = match &arguments.baseline {
                Some(id) => Some(history.get(id).await?),
                None => None,
            };
            (baseline, history.points(&audit.target_name).await?)
        }
        None => (None, Vec::new()),
    };
    let report = Report::new(audit, baseline.as_ref(), points);
    let formats = or_default(arguments.formats, &[ReportFormat::Html]);
    for path in write_reports(&report, &formats, &arguments.output_dir)? {
        println!("report: {path}");
    }
    Ok(ExitCode::SUCCESS)
}

async fn stop_requested() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    if let Ok(mut terminate) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        tokio::select! {
            _ = interrupt => {}
            _ = terminate.recv() => {}
        }
        return;
    }
    interrupt.await.ok();
}

async fn serve(arguments: ServeArgs) -> Result<ExitCode> {
    let service = Service::start(ApiSettings::new(|name| std::env::var(name).ok())?).await?;
    let address = SocketAddr::new(arguments.host, arguments.port);
    let unavailable = |error: std::io::Error| Error::connector(format!("cannot serve on {address}: {error}"));
    let listener = tokio::net::TcpListener::bind(address).await.map_err(unavailable)?;
    let application = router(service.clone()).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, application)
        .with_graceful_shutdown(stop_requested())
        .await
        .map_err(unavailable)?;
    service.shutdown().await;
    Ok(ExitCode::SUCCESS)
}

fn list_connectors(arguments: &JsonArgs) {
    if arguments.json {
        return say_json(&connector_list());
    }
    for (family, name, description) in connector_rows() {
        println!("{family:<13} {name:<18} {description}");
    }
}

fn list_tests(arguments: &JsonArgs) {
    if arguments.json {
        return say_json(&test_list());
    }
    for test in catalog::all() {
        let flags = format!(
            "{}{}",
            if test.quick { "quick" } else { "full" },
            if test.writes { ",writes" } else { "" }
        );
        println!("{:<10} {:<34} {flags:<12} {}", test.id, test.category, test.name);
    }
}

fn block_on(command: impl Future<Output = Result<ExitCode>>) -> Result<ExitCode> {
    tokio::runtime::Runtime::new()
        .map_err(|error| Error::connector(format!("cannot start the runtime: {error}")))?
        .block_on(command)
}

fn main() -> ExitCode {
    let command = Cli::parse().command;
    let level = if matches!(command, Command::Serve(_)) {
        LogLevel::Info
    } else {
        LogLevel::Warning
    };
    configure_logging(level);
    let outcome = match command {
        Command::Init(arguments) => block_on(init(arguments)),
        Command::Discover(arguments) => block_on(discover(arguments)),
        Command::Scan(arguments) => block_on(scan(arguments)),
        Command::Report(arguments) => block_on(report(arguments)),
        Command::Serve(arguments) => block_on(serve(arguments)),
        Command::Connectors(arguments) => {
            list_connectors(&arguments);
            Ok(ExitCode::SUCCESS)
        }
        Command::Tests(arguments) => {
            list_tests(&arguments);
            Ok(ExitCode::SUCCESS)
        }
        Command::Version => {
            println!("mozard {}", mozard::VERSION);
            Ok(ExitCode::SUCCESS)
        }
    };
    outcome.unwrap_or_else(|error| {
        note(&format!("error: {error}"), RED);
        ExitCode::from(error.exit_code())
    })
}
