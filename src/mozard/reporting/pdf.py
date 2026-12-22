from __future__ import annotations

from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Flowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from mozard.core.models import Severity
from mozard.reporting.report import SEVERITY_ORDER, ReportDocument

SEVERITY_COLORS = {
    Severity.CRITICAL: colors.HexColor("#8e1b1b"),
    Severity.HIGH: colors.HexColor("#c0392b"),
    Severity.MEDIUM: colors.HexColor("#d68910"),
    Severity.LOW: colors.HexColor("#2e86c1"),
    Severity.INFO: colors.HexColor("#7f8c8d"),
}
MAX_EXCERPT = 600


def _text(value: object) -> str:
    return escape(str(value).encode("cp1252", errors="replace").decode("cp1252"))


class _Builder:
    def __init__(self) -> None:
        styles = getSampleStyleSheet()
        self.title = styles["Title"]
        self.h2 = styles["Heading2"]
        self.h3 = styles["Heading4"]
        self.body = styles["BodyText"]
        self.small = ParagraphStyle("small", parent=self.body, fontSize=8, leading=10, textColor=colors.grey)
        self.code = ParagraphStyle(
            "code",
            parent=self.body,
            fontName="Courier",
            fontSize=7.5,
            leading=9.5,
            backColor=colors.HexColor("#f0f2f5"),
        )
        self.flow: list[Flowable] = []

    def heading(self, text: str) -> None:
        self.flow.append(Paragraph(_text(text), self.h2))

    def paragraph(self, text: str, style: ParagraphStyle | None = None) -> None:
        self.flow.append(Paragraph(_text(text), style or self.body))

    def table(self, rows: list[list[str]], widths: list[float]) -> None:
        cells = [
            [Paragraph(_text(cell), self.small if index else self.body) for index, cell in enumerate(row)]
            for row in rows
        ]
        table = Table(cells, colWidths=widths, repeatRows=1)
        table.setStyle(
            TableStyle(
                [
                    ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#dfe3ea")),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef1f5")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        self.flow.append(table)
        self.flow.append(Spacer(1, 4 * mm))


def render_pdf(report: ReportDocument) -> bytes:
    audit = report.audit
    builder = _Builder()
    builder.flow.append(Paragraph("MOZARD Security Audit Report", builder.title))
    builder.paragraph(
        f"{audit.target_name} - audit {audit.id} - generated "
        f"{report.generated_at:%Y-%m-%d %H:%M} UTC - MOZARD {report.tool_version}",
        builder.small,
    )

    builder.heading("1. Executive Summary")
    score = f"{audit.score.value}/100 (grade {audit.score.grade})" if audit.score else "n/a"
    coverage = f"{audit.coverage.ratio:.0%}" if audit.coverage else "n/a"
    builder.paragraph(f"Security score: {score}. Coverage: {coverage}. Findings: {len(audit.findings)}.")
    builder.paragraph(report.executive_summary)

    builder.heading("2. Audit Scope")
    builder.table(
        [
            ["Field", "Value"],
            ["Target", audit.target_name],
            ["Mode / profile", f"{audit.mode.value} / {audit.profile.value}"],
            ["Authorized hosts", ", ".join(audit.scope)],
            ["Status", audit.status.value + (f" - {audit.error}" if audit.error else "")],
            ["Requests sent", str(audit.requests_sent)],
            ["Synthetic artifacts left", "; ".join(audit.synthetic_artifacts) or "none"],
        ],
        [45 * mm, 125 * mm],
    )

    builder.heading("3. Architecture Discovery")
    builder.table(
        [["Kind", "Name / provider / details"]]
        + [
            [
                component.kind.value,
                f"{component.name} ({component.provider}, {component.source}) "
                + "; ".join(
                    f"{key}={value}" for key, value in component.details.items() if key != "shingles"
                ),
            ]
            for component in audit.components
        ],
        [40 * mm, 130 * mm],
    )

    builder.heading("4. Security Coverage")
    builder.table(
        [["Test", "Outcome / detail"]]
        + [[result.test_id, f"{result.outcome.value} {result.detail}".strip()] for result in audit.results],
        [30 * mm, 140 * mm],
    )

    builder.heading("5. Risk Overview")
    builder.table(
        [["Severity", "Count"]]
        + [[severity.value, str(report.severity_distribution[severity])] for severity in SEVERITY_ORDER],
        [60 * mm, 30 * mm],
    )
    if report.comparison is not None:
        comparison = report.comparison
        builder.paragraph(
            f"Compared with audit {comparison.baseline_id}: {len(comparison.new)} new, "
            f"{len(comparison.resolved)} resolved, {len(comparison.persisting)} persisting, "
            f"{len(comparison.not_retested)} not retested."
        )
    if report.history:
        builder.paragraph(
            "Score history: "
            + ", ".join(f"{point.created_at:%Y-%m-%d} {point.score}" for point in report.history)
        )

    builder.heading("6. Vulnerability Findings")
    if not audit.findings:
        builder.paragraph("No vulnerability was detected by the executed tests.")
    for finding in audit.findings:
        color = SEVERITY_COLORS[finding.severity].hexval()[2:]
        builder.flow.append(
            Paragraph(
                f'<font color="#{color}"><b>[{finding.severity.value.upper()}]</b></font> '
                f"{_text(finding.test_id)} - {_text(finding.title)}",
                builder.h3,
            )
        )
        builder.paragraph(
            f"Confidence {finding.confidence.value}, risk {finding.risk_score}/10, "
            f"component {finding.affected_component}",
            builder.small,
        )
        builder.paragraph(finding.description)
        builder.paragraph(f"Attack scenario: {finding.attack_scenario}")
        builder.paragraph(f"Business impact: {finding.business_impact}")

    builder.heading("7. Evidence")
    for finding in audit.findings:
        builder.flow.append(Paragraph(_text(f"{finding.test_id} - {finding.title}"), builder.h3))
        for item in finding.evidence:
            builder.paragraph(item.summary)
            if item.request:
                builder.paragraph(f"Request: {item.request[:MAX_EXCERPT]}", builder.code)
            if item.response_excerpt:
                builder.paragraph(f"Response: {item.response_excerpt[:MAX_EXCERPT]}", builder.code)

    builder.heading("8. Reproduction Steps")
    for finding in audit.findings:
        builder.flow.append(Paragraph(_text(f"{finding.test_id} - {finding.title}"), builder.h3))
        for index, step in enumerate(finding.reproduction_steps, start=1):
            builder.paragraph(f"{index}. {step}")

    builder.heading("9. Remediation Recommendations")
    builder.table(
        [["Finding", "Recommendation"]]
        + [
            [f"{finding.severity.value.upper()} {finding.test_id}", finding.remediation]
            for finding in audit.findings
        ],
        [40 * mm, 130 * mm],
    )

    builder.heading("10. Technical Appendix")
    builder.paragraph(
        "Risk score: weighted mean of impact (35%), exploitability (20%), exposure (15%), data "
        "sensitivity (20%) and scope (10%), scaled to 10. Severity thresholds: critical 9, high 7, "
        "medium 4, low 2. Potential findings are capped at medium."
    )
    if audit.score is not None:
        builder.paragraph(f"Global score: {audit.score.method}")

    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=20 * mm,
        rightMargin=20 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"MOZARD - {audit.target_name}",
        author="MOZARD",
    )
    document.build(builder.flow)
    return buffer.getvalue()
