from __future__ import annotations

from enum import StrEnum


class ReportFormat(StrEnum):
    JSON = "json"
    HTML = "html"
    PDF = "pdf"
    SARIF = "sarif"

    @property
    def media_type(self) -> str:
        return {
            ReportFormat.JSON: "application/json",
            ReportFormat.HTML: "text/html; charset=utf-8",
            ReportFormat.PDF: "application/pdf",
            ReportFormat.SARIF: "application/sarif+json",
        }[self]
