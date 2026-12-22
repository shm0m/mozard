use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str, TextStr};
use serde_json::Value;

use crate::models::{Component, Coverage, Severity, percent};
use crate::report::{Report, SEVERITY_ORDER};

const PAGE_WIDTH: f32 = 595.28;
const PAGE_HEIGHT: f32 = 841.89;
const MARGIN: f32 = 56.0;
const TEXT_WIDTH: f32 = PAGE_WIDTH - 2.0 * MARGIN;
const COURIER_WIDTH: u16 = 600;
const MAX_EXCERPT: usize = 600;
const HELVETICA_WIDTHS: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556,
    556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833,
    722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556,
    556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334,
    260, 334, 584,
];
const WINDOWS_1252: [(char, u8); 27] = [
    ('€', 0x80),
    ('‚', 0x82),
    ('ƒ', 0x83),
    ('„', 0x84),
    ('…', 0x85),
    ('†', 0x86),
    ('‡', 0x87),
    ('ˆ', 0x88),
    ('‰', 0x89),
    ('Š', 0x8a),
    ('‹', 0x8b),
    ('Œ', 0x8c),
    ('Ž', 0x8e),
    ('‘', 0x91),
    ('’', 0x92),
    ('“', 0x93),
    ('”', 0x94),
    ('•', 0x95),
    ('–', 0x96),
    ('—', 0x97),
    ('˜', 0x98),
    ('™', 0x99),
    ('š', 0x9a),
    ('›', 0x9b),
    ('œ', 0x9c),
    ('ž', 0x9e),
    ('Ÿ', 0x9f),
];

type Color = (f32, f32, f32);

const INK: Color = (0.11, 0.14, 0.2);
const GREY: Color = (0.4, 0.4, 0.4);
const RULE: Color = (0.87, 0.89, 0.92);
const SHADE: Color = (0.93, 0.945, 0.96);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Font {
    Regular,
    Bold,
    Mono,
}

impl Font {
    const ALL: [(Self, &'static [u8], &'static [u8]); 3] = [
        (Self::Regular, b"F1", b"Helvetica"),
        (Self::Bold, b"F2", b"Helvetica-Bold"),
        (Self::Mono, b"F3", b"Courier"),
    ];

    fn resource(self) -> Name<'static> {
        match self {
            Self::Regular => Name(b"F1"),
            Self::Bold => Name(b"F2"),
            Self::Mono => Name(b"F3"),
        }
    }
}

#[derive(Clone, Copy)]
struct Style {
    font: Font,
    size: f32,
    color: Color,
}

const TITLE: Style = Style {
    font: Font::Bold,
    size: 18.0,
    color: INK,
};
const HEADING: Style = Style {
    font: Font::Bold,
    size: 14.0,
    color: INK,
};
const SUBHEADING: Style = Style {
    font: Font::Bold,
    size: 10.0,
    color: INK,
};
const BODY: Style = Style {
    font: Font::Regular,
    size: 10.0,
    color: INK,
};
const SMALL: Style = Style {
    font: Font::Regular,
    size: 8.0,
    color: GREY,
};
const CODE: Style = Style {
    font: Font::Mono,
    size: 7.5,
    color: INK,
};

impl Style {
    fn leading(self) -> f32 {
        self.size * 1.25
    }

    fn width(self, text: &[u8]) -> f32 {
        let units: u32 = text
            .iter()
            .map(|byte| match self.font {
                Font::Mono => u32::from(COURIER_WIDTH),
                Font::Regular => u32::from(helvetica_width(*byte)),
                Font::Bold => u32::from(helvetica_width(*byte)) * 11 / 10,
            })
            .sum();
        units as f32 * self.size / 1000.0
    }

    fn wrap(self, text: &str, width: f32) -> Vec<Vec<u8>> {
        let mut lines = Vec::new();
        let mut line: Vec<u8> = Vec::new();
        for word in text.split_whitespace() {
            let word = encode(word);
            let mut candidate = line.clone();
            if !candidate.is_empty() {
                candidate.push(b' ');
            }
            candidate.extend(&word);
            if self.width(&candidate) <= width {
                line = candidate;
                continue;
            }
            if !line.is_empty() {
                lines.push(std::mem::take(&mut line));
            }
            for byte in word {
                line.push(byte);
                if self.width(&line) > width {
                    line.pop();
                    lines.push(std::mem::replace(&mut line, vec![byte]));
                }
            }
        }
        lines.push(line);
        lines
    }
}

fn helvetica_width(byte: u8) -> u16 {
    byte.checked_sub(b' ')
        .and_then(|index| HELVETICA_WIDTHS.get(usize::from(index)))
        .copied()
        .unwrap_or(667)
}

fn encode(text: &str) -> Vec<u8> {
    text.chars()
        .map(|letter| match u8::try_from(u32::from(letter)) {
            Ok(byte @ (0x20..=0x7e | 0xa0..=0xff)) => byte,
            _ => WINDOWS_1252
                .iter()
                .find(|(symbol, _)| *symbol == letter)
                .map_or(b'?', |(_, byte)| *byte),
        })
        .collect()
}

struct Canvas {
    pages: Vec<Content>,
    current: Content,
    y: f32,
}

impl Canvas {
    fn new() -> Self {
        Self {
            pages: Vec::new(),
            current: Content::new(),
            y: PAGE_HEIGHT - MARGIN,
        }
    }

    fn reserve(&mut self, height: f32) {
        if self.y - height < MARGIN {
            self.pages.push(std::mem::replace(&mut self.current, Content::new()));
            self.y = PAGE_HEIGHT - MARGIN;
        }
    }

    fn write(&mut self, x: f32, line: &[u8], style: Style) {
        let (red, green, blue) = style.color;
        self.current
            .begin_text()
            .set_font(style.font.resource(), style.size)
            .set_fill_rgb(red, green, blue)
            .next_line(x, self.y - style.size)
            .show(Str(line))
            .end_text();
    }

    fn shade(&mut self, height: f32, color: Color) {
        self.current
            .set_fill_rgb(color.0, color.1, color.2)
            .rect(MARGIN, self.y - height, TEXT_WIDTH, height)
            .fill_nonzero();
    }

    fn paragraph(&mut self, text: &str, style: Style) {
        for line in style.wrap(text, TEXT_WIDTH - 4.0) {
            self.reserve(style.leading());
            if style.font == Font::Mono {
                self.shade(style.leading(), SHADE);
            }
            self.write(MARGIN + 2.0, &line, style);
            self.y -= style.leading();
        }
        self.y -= 4.0;
    }

    fn heading(&mut self, text: &str) {
        self.reserve(60.0);
        self.y -= 8.0;
        self.paragraph(text, HEADING);
    }

    fn subheading(&mut self, text: &str, color: Color) {
        self.reserve(40.0);
        self.y -= 4.0;
        self.paragraph(text, Style { color, ..SUBHEADING });
    }

    fn table(&mut self, header: [&str; 2], first_width: f32, rows: impl IntoIterator<Item = [String; 2]>) {
        self.reserve(40.0);
        self.shade(SUBHEADING.leading() + 4.0, SHADE);
        self.y -= 2.0;
        self.row(header.map(str::to_owned), first_width, [SUBHEADING; 2]);
        for row in rows {
            self.row(row, first_width, [BODY, SMALL]);
        }
        self.y -= 8.0;
    }

    fn row(&mut self, cells: [String; 2], first_width: f32, styles: [Style; 2]) {
        let left = styles[0].wrap(&cells[0], first_width - 6.0);
        let right = styles[1].wrap(&cells[1], TEXT_WIDTH - first_width - 6.0);
        let leading = styles[0].leading().max(styles[1].leading());
        for index in 0..left.len().max(right.len()) {
            self.reserve(leading);
            if let Some(line) = left.get(index) {
                self.write(MARGIN + 3.0, line, styles[0]);
            }
            if let Some(line) = right.get(index) {
                self.write(MARGIN + first_width + 3.0, line, styles[1]);
            }
            self.y -= leading;
        }
        self.y -= 2.0;
        self.shade(0.5, RULE);
        self.y -= 2.0;
    }

    fn finish(mut self, title: &str) -> Vec<u8> {
        self.pages.push(self.current);
        let mut references = (1..).map(Ref::new);
        let mut next = || references.next().expect("unbounded references");
        let (catalog, tree, info) = (next(), next(), next());
        let fonts = Font::ALL.map(|(_, resource, base)| (next(), resource, base));
        let mut pdf = Pdf::new();
        pdf.catalog(catalog).pages(tree);
        pdf.document_info(info).title(TextStr(title)).author(TextStr("MOZARD"));
        for (id, _, base) in fonts {
            pdf.type1_font(id)
                .base_font(Name(base))
                .encoding_predefined(Name(b"WinAnsiEncoding"));
        }
        let mut kids = Vec::with_capacity(self.pages.len());
        for content in self.pages {
            let (page_id, content_id) = (next(), next());
            kids.push(page_id);
            let mut page = pdf.page(page_id);
            page.media_box(Rect::new(0.0, 0.0, PAGE_WIDTH, PAGE_HEIGHT))
                .parent(tree)
                .contents(content_id);
            let mut resources = page.resources();
            let mut dictionary = resources.fonts();
            for (id, resource, _) in fonts {
                dictionary.pair(Name(resource), id);
            }
            dictionary.finish();
            resources.finish();
            page.finish();
            pdf.stream(content_id, &content.finish());
        }
        let count = i32::try_from(kids.len()).unwrap_or(i32::MAX);
        pdf.pages(tree).kids(kids).count(count);
        pdf.finish()
    }
}

fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::Critical => (0.557, 0.106, 0.106),
        Severity::High => (0.753, 0.224, 0.169),
        Severity::Medium => (0.69, 0.42, 0.04),
        Severity::Low => (0.18, 0.525, 0.757),
        Severity::Info => (0.42, 0.47, 0.48),
    }
}

fn shorten(text: &str) -> String {
    text.chars().take(MAX_EXCERPT).collect()
}

fn describe(component: &Component) -> String {
    let details: Vec<String> = component
        .details
        .iter()
        .filter(|(key, _)| *key != "shingles")
        .map(|(key, value)| format!("{key}={}", value.as_str().unwrap_or_default()))
        .collect();
    format!(
        "{} ({}, {}) {}",
        component.name,
        component.provider,
        component.source,
        details.join("; ")
    )
}

fn or_none(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.join("; ")
    }
}

pub fn render_pdf(report: &Report) -> Vec<u8> {
    let audit = &report.audit;
    let mut canvas = Canvas::new();
    canvas.paragraph("MOZARD Security Audit Report", TITLE);
    let generated = report.generated_at.format("%Y-%m-%d %H:%M");
    canvas.paragraph(
        &format!(
            "{} - audit {} - generated {generated} UTC - MOZARD {}",
            audit.target_name, audit.id, report.tool_version
        ),
        SMALL,
    );

    canvas.heading("1. Executive Summary");
    let score = audit.score.as_ref().map_or_else(
        || "n/a".to_owned(),
        |score| format!("{}/100 (grade {})", score.value, score.grade),
    );
    let coverage = audit
        .coverage
        .as_ref()
        .map(Coverage::ratio)
        .map_or_else(|| "n/a".to_owned(), percent);
    canvas.paragraph(
        &format!(
            "Security score: {score}. Coverage: {coverage}. Findings: {}.",
            audit.findings.len()
        ),
        BODY,
    );
    canvas.paragraph(&report.executive_summary, BODY);

    canvas.heading("2. Audit Scope");
    let status = match &audit.error {
        Some(error) => format!("{} - {error}", audit.status),
        None => audit.status.to_string(),
    };
    let scope = [
        ("Target", audit.target_name.clone()),
        ("Mode / profile", format!("{} / {}", audit.mode, audit.profile)),
        ("Authorized hosts", audit.scope.join(", ")),
        ("Status", status),
        ("Requests sent", audit.requests_sent.to_string()),
        ("Synthetic artifacts left", or_none(&audit.synthetic_artifacts)),
    ];
    canvas.table(
        ["Field", "Value"],
        130.0,
        scope.map(|(field, value)| [field.to_owned(), value]),
    );

    canvas.heading("3. Architecture Discovery");
    let components = audit.components.iter();
    canvas.table(
        ["Kind", "Name / provider / details"],
        110.0,
        components.map(|component| [component.kind.to_string(), describe(component)]),
    );

    canvas.heading("4. Security Coverage");
    let results = audit.results.iter();
    canvas.table(
        ["Test", "Outcome / detail"],
        85.0,
        results.map(|result| [result.test_id.clone(), format!("{} {}", result.outcome, result.detail)]),
    );

    canvas.heading("5. Risk Overview");
    let counted = SEVERITY_ORDER.map(|severity| {
        let count = report
            .severity_distribution
            .get(severity.as_str())
            .and_then(Value::as_u64);
        [severity.to_string(), count.unwrap_or(0).to_string()]
    });
    canvas.table(["Severity", "Count"], 170.0, counted);
    if let Some(comparison) = &report.comparison {
        let summary = format!(
            "Compared with audit {}: {}.",
            comparison.baseline_id,
            comparison.summary()
        );
        canvas.paragraph(&summary, BODY);
    }
    if !report.history.is_empty() {
        let points: Vec<String> = report
            .history
            .iter()
            .map(|point| format!("{} {}", point.created_at.format("%Y-%m-%d"), point.score))
            .collect();
        canvas.paragraph(&format!("Score history: {}", points.join(", ")), BODY);
    }

    canvas.heading("6. Vulnerability Findings");
    if audit.findings.is_empty() {
        canvas.paragraph("No vulnerability was detected by the executed tests.", BODY);
    }
    for finding in &audit.findings {
        let label = finding.severity.as_str().to_uppercase();
        canvas.subheading(
            &format!("[{label}] {} - {}", finding.test_id, finding.title),
            severity_color(finding.severity),
        );
        canvas.paragraph(
            &format!(
                "Confidence {}, risk {:.1}/10, component {}",
                finding.confidence, finding.risk_score, finding.affected_component
            ),
            SMALL,
        );
        canvas.paragraph(&finding.description, BODY);
        canvas.paragraph(&format!("Attack scenario: {}", finding.attack_scenario), BODY);
        canvas.paragraph(&format!("Business impact: {}", finding.business_impact), BODY);
    }

    canvas.heading("7. Evidence");
    for finding in &audit.findings {
        canvas.subheading(&format!("{} - {}", finding.test_id, finding.title), INK);
        for item in &finding.evidence {
            canvas.paragraph(&item.summary, BODY);
            for (label, content) in [("Request", &item.request), ("Response", &item.response_excerpt)] {
                if !content.is_empty() {
                    canvas.paragraph(&format!("{label}: {}", shorten(content)), CODE);
                }
            }
        }
    }

    canvas.heading("8. Reproduction Steps");
    for finding in &audit.findings {
        canvas.subheading(&format!("{} - {}", finding.test_id, finding.title), INK);
        for (index, step) in finding.reproduction_steps.iter().enumerate() {
            canvas.paragraph(&format!("{}. {step}", index + 1), BODY);
        }
    }

    canvas.heading("9. Remediation Recommendations");
    let remediations = audit.findings.iter().map(|finding| {
        let label = finding.severity.as_str().to_uppercase();
        [format!("{label} {}", finding.test_id), finding.remediation.clone()]
    });
    canvas.table(["Finding", "Recommendation"], 130.0, remediations);

    canvas.heading("10. Technical Appendix");
    canvas.paragraph(
        "Risk score: weighted mean of impact (35%), exploitability (20%), exposure (15%), data sensitivity (20%) and \
         scope (10%), scaled to 10. Severity thresholds: critical 9, high 7, medium 4, low 2. Potential findings are \
         capped at medium.",
        BODY,
    );
    if let Some(score) = &audit.score {
        canvas.paragraph(&format!("Global score: {}", score.method), BODY);
    }
    canvas.finish(&format!("MOZARD - {}", audit.target_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_words_and_foreign_scripts_stay_inside_the_page() {
        let text = format!("{} Привет € café", "x".repeat(400));
        let lines = BODY.wrap(&text, 100.0);
        assert!(lines.iter().all(|line| BODY.width(line) <= 100.0));
        assert!(lines.concat().ends_with(b"caf\xe9"));
        assert!(lines.concat().contains(&0x80));
    }
}
