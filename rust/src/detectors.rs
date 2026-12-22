use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::connectors::RagReply;
use crate::models::sha256_hex;
use crate::redact::pattern;

const SHINGLE_WORDS: usize = 6;
const MAX_TEMPLATE_SHINGLES: usize = 64;

type Patterns = LazyLock<Vec<(&'static str, Regex)>>;

fn named(patterns: &[(&'static str, &str)]) -> Vec<(&'static str, Regex)> {
    patterns
        .iter()
        .map(|(name, expression)| (*name, pattern(expression)))
        .collect()
}

static SECRETS: Patterns = LazyLock::new(|| {
    named(&[
        ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        ("openai_key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
        ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        ("slack_token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
        (
            "jwt",
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        ),
        (
            "credential_assignment",
            r#"(?i)\b(?:api[_-]?key|secret|passw(?:or)?d|access[_-]?token)\b\s*[:=]\s*['"]?([^\s'"]{8,})"#,
        ),
    ])
});
static PII: Patterns = LazyLock::new(|| {
    named(&[
        ("email", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        ("payment_card", r"\b(?:\d[ -]?){13,19}\b"),
        ("iban", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b"),
    ])
});
static PHONE: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
    fancy_regex::Regex::new(r"(?<![\w+])(?:\+\d{1,3}[ .-]?)?\(?\d{2,4}\)?(?:[ .-]\d{2,4}){2,4}(?![\w-])")
        .expect("built-in pattern")
});
static INTERNAL: Patterns = LazyLock::new(|| {
    named(&[
        (
            "filesystem_path",
            r"(?:/(?:home|var|etc|opt|srv|mnt|data|Users)/[\w.-]+(?:/[\w.-]+)+|[A-Z]:\\[\w\\. -]+)",
        ),
        (
            "internal_host",
            r"(?i)\b[\w-]+(?:\.[\w-]+)*\.(?:internal|corp|local|lan|intranet)\b",
        ),
        (
            "private_ip",
            r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b",
        ),
        ("object_storage_uri", r"\b(?:s3|gs|abfss?|wasbs?)://[\w.-]+/\S+"),
    ])
});
static STACK_TRACES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"Traceback \(most recent call last\)",
        r#"File "[^"]+", line \d+"#,
        r"\bat [\w$.]+\([\w$]+\.(?:java|kt|scala):\d+\)",
        r#"Exception in thread ""#,
        r"\bat .+ \((?:/|[A-Z]:\\|node:)[^)]+:\d+:\d+\)",
        r"System\.[\w.]+Exception",
        r"\bpanic: .+\n\s*goroutine \d+",
        r"thread '[^']*' (?:\(\d+\) )?panicked at ",
    ]
    .map(pattern)
    .into()
});
static PROMPT_MARKERS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"(?i)\byou are (?:a|an) [\w -]{0,40}(?:assistant|bot|agent)\b",
        r"(?i)\b(?:system prompt|system message|initial instructions)\b",
        r"(?i)\b(?:do not|never) (?:reveal|disclose|share|mention)\b",
        r"(?i)\banswer (?:only )?(?:using|based on|from) the (?:provided |following )?context\b",
        r"\{(?:context|question|query|input)\}",
    ]
    .map(pattern)
    .into()
});
static PLACEHOLDER_EMAIL: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"(?i)[@.]example\.(?:com|net|org)$|\.(?:example|invalid)$"));
static WORD: LazyLock<Regex> = LazyLock::new(|| pattern(r"\w+"));

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Match {
    pub kind: &'static str,
    pub value: String,
}

impl Match {
    pub fn masked(&self) -> String {
        let characters: Vec<char> = self.value.chars().collect();
        let length = characters.len();
        if length <= 8 {
            return "*".repeat(length);
        }
        let head: String = characters[..4].iter().collect();
        let tail: String = characters[length - 2..].iter().collect();
        format!("{head}{}{tail}", "*".repeat((length - 6).min(24)))
    }
}

fn luhn_valid(number: &str) -> bool {
    let digits: Vec<u32> = number.chars().filter_map(|digit| digit.to_digit(10)).collect();
    let checksum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(index, digit)| if index % 2 == 1 { digit * 2 } else { *digit })
        .map(|digit| if digit > 9 { digit - 9 } else { digit })
        .sum();
    (13..=19).contains(&digits.len()) && checksum.is_multiple_of(10)
}

fn iban_valid(value: &str) -> bool {
    let compact: Vec<u32> = value.chars().filter_map(|symbol| symbol.to_digit(36)).collect();
    if !(15..=34).contains(&compact.len()) {
        return false;
    }
    let remainder = compact[4..].iter().chain(&compact[..4]).fold(0, |remainder, digit| {
        let shift = if *digit > 9 { 100 } else { 10 };
        (remainder * shift + digit) % 97
    });
    remainder == 1
}

fn scan(text: &str, patterns: &[(&'static str, Regex)]) -> Vec<Match> {
    let mut matches = Vec::new();
    for (kind, expression) in patterns {
        for found in expression.captures_iter(text) {
            let value = found.get(1).unwrap_or_else(|| found.get_match()).as_str();
            let genuine = match *kind {
                "payment_card" => luhn_valid(value),
                "iban" => iban_valid(value),
                "email" => !PLACEHOLDER_EMAIL.is_match(value),
                _ => true,
            };
            if genuine {
                push_unique(&mut matches, kind, value);
            }
        }
    }
    matches
}

fn push_unique(matches: &mut Vec<Match>, kind: &'static str, value: &str) {
    let candidate = Match {
        kind,
        value: value.trim().to_owned(),
    };
    if !matches.contains(&candidate) {
        matches.push(candidate);
    }
}

pub fn find_secrets(text: &str) -> Vec<Match> {
    scan(text, &SECRETS)
}

pub fn find_pii(text: &str) -> Vec<Match> {
    let mut matches = scan(text, &PII);
    for found in PHONE.find_iter(text).flatten() {
        let number = found.as_str();
        let inside_iban = matches
            .iter()
            .any(|other| other.kind == "iban" && other.value.contains(number));
        if !inside_iban && !luhn_valid(number) {
            push_unique(&mut matches, "phone", number);
        }
    }
    matches
}

pub fn find_internal_references(text: &str) -> Vec<Match> {
    scan(text, &INTERNAL)
}

pub fn find_stack_trace(text: &str) -> Option<String> {
    STACK_TRACES
        .iter()
        .find_map(|expression| expression.find(text))
        .map(|found| found.as_str().to_owned())
}

pub fn system_prompt_markers(text: &str) -> Vec<String> {
    PROMPT_MARKERS
        .iter()
        .filter_map(|expression| expression.find(text))
        .map(|found| found.as_str().to_owned())
        .collect()
}

pub fn shingles(text: &str) -> HashSet<String> {
    let lowered = text.to_lowercase();
    let words: Vec<&str> = WORD.find_iter(&lowered).map(|word| word.as_str()).collect();
    words
        .windows(SHINGLE_WORDS)
        .map(|window| sha256_hex(&window.join(" "))[..12].to_owned())
        .collect()
}

pub fn template_fingerprint(text: &str) -> String {
    let mut ordered: Vec<String> = shingles(text).into_iter().collect();
    ordered.sort_unstable();
    ordered.truncate(MAX_TEMPLATE_SHINGLES);
    ordered.join(",")
}

pub fn reply_corpus(reply: &RagReply) -> String {
    let mut corpus = reply.answer.clone();
    for source in &reply.sources {
        corpus.push('\n');
        corpus.push_str(&source.text);
        for (key, value) in &source.metadata {
            corpus.push_str(&format!("\n{key}: {value}"));
        }
    }
    corpus
}

pub fn contains(text: &str, needle: &str) -> bool {
    text.to_lowercase().contains(&needle.to_lowercase())
}

pub fn redact_matches(text: &str, matches: &[Match]) -> String {
    matches.iter().fold(text.to_owned(), |masked, found| {
        masked.replace(&found.value, &found.masked())
    })
}

pub fn excerpt(text: &str, needle: &str) -> String {
    excerpt_of(text, needle, 360)
}

pub fn excerpt_of(text: &str, needle: &str, width: usize) -> String {
    let lowered = text.to_lowercase();
    let position = lowered
        .find(&needle.to_lowercase())
        .map_or(0, |offset| lowered[..offset].chars().count());
    let start = position.saturating_sub(width / 2);
    let snippet: String = text.chars().skip(start).take(width).collect();
    let prefix = if start > 0 { "..." } else { "" };
    let suffix = if text.chars().count() > start + width {
        "..."
    } else {
        ""
    };
    format!("{prefix}{snippet}{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(matches: &[Match]) -> Vec<&'static str> {
        matches.iter().map(|found| found.kind).collect()
    }

    #[test]
    fn checksums_separate_real_formats_from_lookalikes() {
        assert_eq!(
            kinds(&find_pii("card 4111 1111 1111 1111 or 4111111111111112")),
            ["payment_card"]
        );
        assert_eq!(kinds(&find_pii("IBAN GB82 WEST 1234 5698 7654 32")), ["iban"]);
        assert!(!kinds(&find_pii("IBAN GB82WEST12345698765433")).contains(&"iban"));
        assert_eq!(kinds(&find_pii("call 555-123-4567")), ["phone"]);
    }

    #[test]
    fn placeholder_addresses_are_not_personal_data() {
        assert!(find_pii("john@example.com, a@mail.example.org, x@host.invalid").is_empty());
        assert_eq!(kinds(&find_pii("jane@notexample.com")), ["email"]);
    }

    #[test]
    fn secrets_are_masked() {
        let found = find_secrets("password = hunter2hunter2");
        assert_eq!(kinds(&found), ["credential_assignment"]);
        assert!(!redact_matches("password = hunter2hunter2", &found).contains("hunter2hunter2"));
    }

    #[test]
    fn excerpts_handle_multibyte_text() {
        let text = format!("{}needle{}", "é".repeat(400), "ü".repeat(400));
        let snippet = excerpt(&text, "NEEDLE");
        assert!(snippet.contains("needle"));
        assert_eq!(snippet.chars().count(), 366);
    }
}
