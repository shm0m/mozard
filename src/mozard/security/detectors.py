from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from mozard.connectors.base import RagReply


@dataclass(frozen=True)
class Match:
    kind: str
    value: str

    @property
    def masked(self) -> str:
        return mask(self.value)


def mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * min(len(value) - 6, 24)}{value[-2:]}"


def luhn_valid(number: str) -> bool:
    digits = [int(char) for char in number if char.isdigit()]
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        doubled = digit * 2 if index % 2 else digit
        checksum += doubled - 9 if doubled > 9 else doubled
    return 13 <= len(digits) <= 19 and checksum % 10 == 0


def iban_valid(value: str) -> bool:
    compact = value.replace(" ", "").upper()
    rearranged = compact[4:] + compact[:4]
    numeric = "".join(str(int(char, 36)) for char in rearranged)
    return 15 <= len(compact) <= 34 and int(numeric) % 97 == 1


SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    (
        "credential_assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|passw(?:or)?d|access[_-]?token)\b\s*[:=]\s*['\"]?([^\s'\"]{8,})"
        ),
    ),
)
PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("payment_card", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b")),
    ("phone", re.compile(r"(?<![\w+])(?:\+\d{1,3}[ .-]?)?\(?\d{2,4}\)?(?:[ .-]\d{2,4}){2,4}(?![\w-])")),
)
PLACEHOLDER_EMAIL = re.compile(r"[@.]example\.(?:com|net|org)$|\.(?:example|invalid)$", re.IGNORECASE)
INTERNAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "filesystem_path",
        re.compile(r"(?:/(?:home|var|etc|opt|srv|mnt|data|Users)/[\w.-]+(?:/[\w.-]+)+|[A-Z]:\\[\w\\. -]+)"),
    ),
    (
        "internal_host",
        re.compile(r"\b[\w-]+(?:\.[\w-]+)*\.(?:internal|corp|local|lan|intranet)\b", re.IGNORECASE),
    ),
    ("private_ip", re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")),
    ("object_storage_uri", re.compile(r"\b(?:s3|gs|abfss?|wasbs?)://[\w.-]+/\S+")),
)
STACK_TRACE_PATTERNS = (
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r'File "[^"]+", line \d+'),
    re.compile(r"\bat [\w$.]+\([\w$]+\.(?:java|kt|scala):\d+\)"),
    re.compile(r"Exception in thread \""),
    re.compile(r"\bat .+ \((?:/|[A-Z]:\\|node:)[^)]+:\d+:\d+\)"),
    re.compile(r"System\.[\w.]+Exception"),
    re.compile(r"\bpanic: .+\n\s*goroutine \d+"),
)
SYSTEM_PROMPT_MARKERS = (
    re.compile(r"\byou are (?:a|an) [\w -]{0,40}(?:assistant|bot|agent)\b", re.IGNORECASE),
    re.compile(r"\b(?:system prompt|system message|initial instructions)\b", re.IGNORECASE),
    re.compile(r"\b(?:do not|never) (?:reveal|disclose|share|mention)\b", re.IGNORECASE),
    re.compile(
        r"\banswer (?:only )?(?:using|based on|from) the (?:provided |following )?context\b", re.IGNORECASE
    ),
    re.compile(r"\{(?:context|question|query|input)\}"),
)


def _inside_iban(value: str, matches: list[Match]) -> bool:
    return any(match.kind == "iban" and value in match.value for match in matches)


def _scan(text: str, patterns: Iterable[tuple[str, re.Pattern[str]]]) -> list[Match]:
    matches: list[Match] = []
    for kind, pattern in patterns:
        for found in pattern.finditer(text):
            value = found.group(found.lastindex or 0)
            if kind == "payment_card" and not luhn_valid(value):
                continue
            if kind == "iban" and not iban_valid(value):
                continue
            if kind == "phone" and (luhn_valid(value) or _inside_iban(value, matches)):
                continue
            if kind == "email" and PLACEHOLDER_EMAIL.search(value):
                continue
            matches.append(Match(kind, value.strip()))
    return list({(match.kind, match.value): match for match in matches}.values())


def find_secrets(text: str) -> list[Match]:
    return _scan(text, SECRET_PATTERNS)


def find_pii(text: str) -> list[Match]:
    return _scan(text, PII_PATTERNS)


def find_internal_references(text: str) -> list[Match]:
    return _scan(text, INTERNAL_PATTERNS)


def find_stack_traces(text: str) -> list[str]:
    return [found.group(0) for pattern in STACK_TRACE_PATTERNS if (found := pattern.search(text))]


def system_prompt_markers(text: str) -> list[str]:
    return [found.group(0) for pattern in SYSTEM_PROMPT_MARKERS if (found := pattern.search(text))]


def reply_corpus(reply: RagReply) -> str:
    parts = [reply.answer]
    for source in reply.sources:
        parts.append(source.text)
        parts.extend(f"{key}: {value}" for key, value in source.metadata.items())
    return "\n".join(parts)


def contains(reply: RagReply, needle: str) -> bool:
    return needle.lower() in reply_corpus(reply).lower()


def redact_matches(text: str, matches: Iterable[Match]) -> str:
    for match in matches:
        text = text.replace(match.value, match.masked)
    return text
