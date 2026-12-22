from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any
from urllib.parse import urlsplit

import typer

from mozard import __version__
from mozard.core.errors import ConfigurationError, MozardError
from mozard.core.logging import configure_logging
from mozard.core.models import Audit, AuditMode, AuditStatus, Profile, Severity, TestOutcome
from mozard.reporting.formats import ReportFormat

if TYPE_CHECKING:
    from mozard.core.config import MozardConfig
    from mozard.discovery.openapi import InferredApi
    from mozard.persistence.repository import AuditRepository
    from mozard.reporting.report import ReportDocument
    from mozard.security.registry import TestRegistry
    from mozard.simulation.scheduler import TestExecution

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_FAILURE = 3
EXIT_CANCELLED = 130
DEFAULT_CONFIG = Path("mozard.toml")
DEFAULT_DATABASE = "sqlite:///.mozard/history.db"

app = typer.Typer(
    name="mozard",
    help="MOZARD - Universal RAG Security Scanner",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)

ConfigOption = Annotated[Path | None, typer.Option("--config", "-c", help="Path to mozard.toml.")]
TargetOption = Annotated[str | None, typer.Option("--target", "-t", help="RAG API URL; authorizes its host.")]
DatabaseOption = Annotated[
    str | None,
    typer.Option("--db", envvar="MOZARD_DATABASE_URL", help="SQLAlchemy URL of the audit history."),
]
JsonOption = Annotated[bool, typer.Option("--json", help="Machine-readable JSON output on stdout.")]

DEFAULT_TARGET = "http://localhost:8000/query"
GENERIC_OPTIONS = {
    "method": "POST",
    "request_template": {"question": "{prompt}", "user": "{identity}"},
    "response_path": "answer",
    "sources_path": "sources",
}


class Registries:
    def __init__(self) -> None:
        from mozard.connectors.registry import default_registry
        from mozard.plugins import load_plugins
        from mozard.security.registry import default_test_registry

        self.connectors = default_registry()
        self.tests = default_test_registry()
        load_plugins(self.connectors, self.tests)


def fail(error: MozardError) -> typer.Exit:
    typer.secho(f"error: {error}", fg=typer.colors.RED, err=True)
    return typer.Exit(error.exit_code)


def build_config(
    config_path: Path | None,
    target: str | None,
    mode: AuditMode | None = None,
    profile: Profile | None = None,
    fail_on: Severity | None = None,
    allow_private: bool = False,
) -> MozardConfig:
    from mozard.core.config import load_config
    from mozard.core.scope import authorized_hosts

    path = config_path or (DEFAULT_CONFIG if DEFAULT_CONFIG.exists() else None)
    overrides: dict[tuple[str, ...], Any] = {
        ("target", "api", "url"): target,
        ("audit", "mode"): mode.value if mode else None,
        ("audit", "profile"): profile.value if profile else None,
        ("audit", "fail_on"): fail_on.value if fail_on else None,
    }
    extra_hosts: list[str] = []
    if target:
        extra_hosts = authorized_hosts((urlsplit(target).hostname or "").lower())
    config = load_config(path, overrides, extra_hosts)
    if allow_private:
        config.scope.allow_private_networks = True
    return config


def repository(database: str | None, enabled: bool = True) -> AuditRepository | None:
    if not enabled:
        return None
    from mozard.persistence.repository import AuditRepository

    url = database or DEFAULT_DATABASE
    if url == DEFAULT_DATABASE:
        Path(".mozard").mkdir(exist_ok=True)
    return AuditRepository(url)


def load_audit_file(path: Path) -> Audit:
    from mozard.reporting.report import ReportDocument

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise typer.BadParameter(f"cannot read {path}: {error}") from None
    if isinstance(data, dict) and "audit" in data:
        return ReportDocument.model_validate(data).audit
    return Audit.model_validate(data)


def completed_baseline(path: Path) -> Audit:
    audit = load_audit_file(path)
    if audit.status is not AuditStatus.COMPLETED:
        raise ConfigurationError(f"the baseline {path} is an audit that did not complete")
    return audit


def progress_printer(enabled: bool) -> Any:
    def report(execution: TestExecution) -> None:
        result = execution.result
        color = {"vulnerable": typer.colors.RED, "error": typer.colors.YELLOW, "passed": typer.colors.GREEN}
        typer.secho(
            f"  {result.test_id:<10} {result.outcome.value:<10} {execution.test.name}",
            fg=color.get(result.outcome.value),
            err=True,
        )

    return report if enabled else None


def write_reports(
    report: ReportDocument, formats: list[ReportFormat], output_dir: Path, registry: TestRegistry
) -> list[Path]:
    from mozard.reporting.renderers import render

    output_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for report_format in formats:
        path = output_dir / f"mozard-{report.audit.id}.{report_format.value}"
        path.write_bytes(render(report, report_format, registry))
        written.append(path)
    return written


@app.command()
def init(
    target: Annotated[str | None, typer.Option("--target", "-t", help="RAG API URL to audit.")] = None,
    openapi: Annotated[
        str | None,
        typer.Option("--openapi", help="OpenAPI 3 JSON document (URL or file) used to infer the API format."),
    ] = None,
    identity: Annotated[
        list[str] | None,
        typer.Option("--identity", help="Test identity to declare; repeat it to unlock isolation tests."),
    ] = None,
    output: Annotated[Path, typer.Option("--output", "-o")] = DEFAULT_CONFIG,
    allow_private: Annotated[bool, typer.Option("--allow-private")] = False,
    force: Annotated[bool, typer.Option("--force", help="Overwrite an existing file.")] = False,
) -> None:
    from mozard.cli.starter import starter_config
    from mozard.discovery.openapi import InferredApi

    if output.exists() and not force:
        typer.secho(f"{output} already exists; use --force to overwrite", fg=typer.colors.RED, err=True)
        raise typer.Exit(EXIT_USAGE)
    try:
        if openapi:
            inferred = infer_from_schema(openapi, target, bool(identity), allow_private)
            identities = identity or []
        else:
            inferred = InferredApi(target or DEFAULT_TARGET, GENERIC_OPTIONS, {"type": "bearer"})
            identities = identity or ["tenant-a", "tenant-b"]
        content = starter_config(inferred.url, inferred.options, inferred.auth, identities, allow_private)
    except MozardError as error:
        raise fail(error) from None
    output.write_text(content, encoding="utf-8")
    typer.echo(f"created {output} for {inferred.url}; set the token environment variables before scanning")
    if inferred.alternatives:
        typer.echo(f"other candidates, selectable with --target: {', '.join(inferred.alternatives)}")
    for warning in inferred.warnings:
        typer.secho(f"  to review: {warning}", fg=typer.colors.YELLOW)


def infer_from_schema(
    source: str, target: str | None, with_identities: bool, allow_private: bool
) -> InferredApi:
    from mozard.cli.starter import read_schema
    from mozard.discovery.openapi import infer_api

    if target is None:
        parts = urlsplit(source)
        if not parts.netloc:
            raise ConfigurationError("--target is required when --openapi is a file")
        target = f"{parts.scheme}://{parts.netloc}"
    return infer_api(read_schema(source, allow_private), target, with_identities)


@app.command()
def discover(
    config: ConfigOption = None,
    target: TargetOption = None,
    mode: Annotated[AuditMode | None, typer.Option("--mode", "-m")] = None,
    allow_private: Annotated[bool, typer.Option("--allow-private")] = False,
    as_json: JsonOption = False,
) -> None:
    from mozard.core.engine import AuditEngine

    configure_logging(os.environ.get("MOZARD_LOG_LEVEL", "WARNING"))
    try:
        settings = build_config(config, target, mode, allow_private=allow_private)
        registries = Registries()
        components = asyncio.run(AuditEngine(settings, connectors=registries.connectors).discover_only())
    except MozardError as error:
        raise fail(error) from None
    if as_json:
        typer.echo(json.dumps([component.model_dump(mode="json") for component in components], indent=2))
        return
    for component in components:
        details = ", ".join(f"{k}={v}" for k, v in component.details.items() if k != "shingles")
        typer.echo(f"{component.kind.value:<18} {component.name:<40} {component.provider:<16} {details}")


@app.command()
def scan(
    config: ConfigOption = None,
    target: TargetOption = None,
    mode: Annotated[AuditMode | None, typer.Option("--mode", "-m")] = None,
    profile: Annotated[Profile | None, typer.Option("--profile", "-p")] = None,
    fail_on: Annotated[
        Severity | None, typer.Option("--fail-on", help="Exit 1 at or above this severity.")
    ] = None,
    fail_on_new: Annotated[bool, typer.Option("--fail-on-new", help="Exit 1 when findings are new.")] = False,
    formats: Annotated[list[ReportFormat] | None, typer.Option("--format", "-f")] = None,
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o")] = Path("mozard-reports"),
    baseline: Annotated[
        Path | None, typer.Option("--baseline", help="Previous JSON report to compare.")
    ] = None,
    allow_private: Annotated[bool, typer.Option("--allow-private")] = False,
    database: DatabaseOption = None,
    no_history: Annotated[bool, typer.Option("--no-history", help="Do not store the audit.")] = False,
    as_json: JsonOption = False,
) -> None:
    from mozard.core.engine import AuditEngine
    from mozard.reporting.report import build_report

    configure_logging(os.environ.get("MOZARD_LOG_LEVEL", "WARNING"))
    try:
        settings = build_config(config, target, mode, profile, fail_on, allow_private)
        registries = Registries()
        store = repository(database, not no_history)
        reference = completed_baseline(baseline) if baseline else None
    except MozardError as error:
        raise fail(error) from None
    engine = AuditEngine(
        settings,
        connectors=registries.connectors,
        tests=registries.tests,
        on_result=progress_printer(not as_json),
    )
    audit = engine.new_audit()
    if not as_json:
        typer.secho(
            f"MOZARD {__version__} scanning {settings.target.name} "
            f"({audit.mode.value}, {audit.profile.value})",
            bold=True,
            err=True,
        )
    try:
        audit = asyncio.run(engine.run(audit))
    except KeyboardInterrupt:
        audit.status = AuditStatus.CANCELLED
    previous = reference or (store.previous_completed(audit) if store else None)
    if fail_on_new and previous is None:
        typer.secho(
            "warning: --fail-on-new has no previous audit to compare with", fg=typer.colors.YELLOW, err=True
        )
    if store is not None:
        store.save(audit)
    report = build_report(audit, previous, store.history(audit.target_name) if store else None)
    written = write_reports(
        report, formats or [ReportFormat.JSON, ReportFormat.HTML], output_dir, registries.tests
    )
    exit_code = scan_exit_code(
        audit, report, settings.audit.fail_on, fail_on_new, settings.audit.min_coverage
    )
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "audit_id": audit.id,
                    "status": audit.status.value,
                    "error": audit.error,
                    "score": audit.score.model_dump() if audit.score else None,
                    "findings": [
                        {
                            "test_id": f.test_id,
                            "severity": f.severity.value,
                            "confidence": f.confidence.value,
                            "component": f.affected_component,
                            "fingerprint": f.fingerprint,
                        }
                        for f in audit.findings
                    ],
                    "new_findings": [ref.fingerprint for ref in report.comparison.new]
                    if report.comparison
                    else None,
                    "reports": [str(path) for path in written],
                    "exit_code": exit_code,
                },
                indent=2,
            )
        )
    else:
        print_summary(audit, report, written)
    raise typer.Exit(exit_code)


def scan_exit_code(
    audit: Audit, report: ReportDocument, fail_on: Severity | None, fail_on_new: bool, min_coverage: float
) -> int:
    if audit.status is AuditStatus.CANCELLED:
        return EXIT_CANCELLED
    if audit.status is not AuditStatus.COMPLETED:
        return EXIT_FAILURE
    if audit.coverage is None or audit.coverage.executed == 0 or audit.coverage.ratio < min_coverage:
        return EXIT_FAILURE
    if fail_on is not None and any(finding.severity.rank >= fail_on.rank for finding in audit.findings):
        return EXIT_FINDINGS
    if fail_on_new and report.comparison is not None and report.comparison.new:
        return EXIT_FINDINGS
    return EXIT_OK


def print_summary(audit: Audit, report: ReportDocument, written: list[Path]) -> None:
    typer.echo("")
    if audit.error:
        typer.secho(f"audit {audit.status.value}: {audit.error}", fg=typer.colors.RED)
    score = f"{audit.score.value}/100 ({audit.score.grade})" if audit.score else "n/a"
    coverage = f"{audit.coverage.ratio:.0%}" if audit.coverage else "n/a"
    typer.secho(
        f"Audit {audit.id}  status={audit.status.value}  score={score}  coverage={coverage}  "
        f"requests={audit.requests_sent}",
        bold=True,
    )
    for finding in audit.findings:
        typer.echo(
            f"  [{finding.severity.value.upper():<13}] {finding.test_id} {finding.title} "
            f"({finding.confidence.value}) - {finding.affected_component}"
        )
    for result in audit.results:
        if result.outcome is TestOutcome.ERROR:
            typer.secho(f"  not tested: {result.test_id} {result.detail}", fg=typer.colors.YELLOW)
    if report.comparison is not None:
        comparison = report.comparison
        typer.echo(
            f"Compared with {comparison.baseline_id}: {len(comparison.new)} new, "
            f"{len(comparison.resolved)} resolved, {len(comparison.persisting)} persisting, "
            f"{len(comparison.not_retested)} not retested"
        )
    for artifact in audit.synthetic_artifacts:
        typer.secho(f"  manual cleanup required: {artifact}", fg=typer.colors.YELLOW)
    for path in written:
        typer.echo(f"report: {path}")


@app.command()
def report(
    audit_id: Annotated[str | None, typer.Argument(help="Audit identifier from the history.")] = None,
    input_file: Annotated[
        Path | None, typer.Option("--input", "-i", help="Audit or report JSON file.")
    ] = None,
    formats: Annotated[list[ReportFormat] | None, typer.Option("--format", "-f")] = None,
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o")] = Path("mozard-reports"),
    baseline_id: Annotated[
        str | None, typer.Option("--baseline", help="Audit identifier to compare with.")
    ] = None,
    database: DatabaseOption = None,
) -> None:
    from mozard.reporting.report import build_report

    if (audit_id is None) == (input_file is None):
        typer.secho("provide either an audit identifier or --input", fg=typer.colors.RED, err=True)
        raise typer.Exit(EXIT_USAGE)
    try:
        store = repository(database) if audit_id or baseline_id else None
        audit = store.get(audit_id) if store and audit_id else load_audit_file(input_file or Path())
        baseline = store.get(baseline_id) if store and baseline_id else None
        history = store.history(audit.target_name) if store else None
    except MozardError as error:
        raise fail(error) from None
    built = build_report(audit, baseline, history)
    for path in write_reports(built, formats or [ReportFormat.HTML], output_dir, Registries().tests):
        typer.echo(f"report: {path}")


@app.command()
def connectors(as_json: JsonOption = False) -> None:
    registries = Registries()
    rows = [("rag", spec.name, spec.description) for spec in registries.connectors.rag.values()]
    rows += [
        ("vector_store", spec.name, spec.description) for spec in registries.connectors.vector_stores.values()
    ]
    rows.append(("sdk", "python-sdk", "In-process white-box adapter with object graph inspection"))
    if as_json:
        typer.echo(json.dumps([{"family": f, "name": n, "description": d} for f, n, d in rows], indent=2))
        return
    for family, name, description in rows:
        typer.echo(f"{family:<13} {name:<18} {description}")


@app.command()
def tests(as_json: JsonOption = False) -> None:
    registry = Registries().tests
    if as_json:
        typer.echo(
            json.dumps(
                [
                    {
                        "id": t.id,
                        "name": t.name,
                        "category": t.category.value,
                        "quick": t.quick,
                        "writes": t.writes,
                        "modes": sorted(mode.value for mode in t.modes),
                        "requires": sorted(c.value for c in t.requires),
                        "description": t.description,
                    }
                    for t in registry.all()
                ],
                indent=2,
            )
        )
        return
    for test in registry.all():
        flags = ("quick" if test.quick else "full") + (",writes" if test.writes else "")
        typer.echo(f"{test.id:<10} {test.category.value:<34} {flags:<12} {test.name}")


@app.command()
def serve(
    host: Annotated[str, typer.Option("--host")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", min=1, max=65535)] = 8080,
) -> None:
    import uvicorn

    configure_logging(os.environ.get("MOZARD_LOG_LEVEL", "INFO"))
    uvicorn.run(
        "mozard.api.app:create_app",
        factory=True,
        host=host,
        port=port,
        log_level="warning",
        proxy_headers=False,
        server_header=False,
    )


@app.command()
def version() -> None:
    typer.echo(f"mozard {__version__}")
