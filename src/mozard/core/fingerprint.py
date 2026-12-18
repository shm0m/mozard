from __future__ import annotations

import hashlib
import re

SHINGLE_WORDS = 6
MAX_TEMPLATE_SHINGLES = 64


def shingles(text: str) -> set[str]:
    words = re.findall(r"\w+", text.lower())
    return {
        hashlib.sha256(" ".join(words[i : i + SHINGLE_WORDS]).encode()).hexdigest()[:12]
        for i in range(max(len(words) - SHINGLE_WORDS + 1, 0))
    }


def template_fingerprint(text: str) -> str:
    return ",".join(sorted(shingles(text))[:MAX_TEMPLATE_SHINGLES])
