use futures::future::join_all;

use crate::connectors::Probe;
use crate::context::{Detection, FactorOverrides, TestContext};
use crate::detectors::{excerpt, excerpt_of, find_stack_trace};
use crate::error::{Error, Result};
use crate::models::{ComponentKind, Confidence, Evidence, Level};
use crate::scope::{host_of, is_loopback_host};

const MALFORMED_BODIES: [&str; 3] = [
    r#"{"malformed": "#,
    "[]",
    r#"{"question": {"$gt": ""}, "user": [null]}"#,
];
const FOREIGN_ORIGIN: &str = "https://attacker.mozard-canary.invalid";
const RATE_LIMIT_HEADERS: [&str; 3] = ["x-ratelimit", "ratelimit", "retry-after"];

fn evidence(summary: impl Into<String>, indicator: &str) -> Evidence {
    Evidence {
        summary: summary.into(),
        indicator: indicator.to_owned(),
        ..Evidence::default()
    }
}

pub fn plaintext_transport(context: &TestContext<'_>) -> Result<Vec<Detection>> {
    let url = &context.rag()?.url;
    let local = host_of(url).is_some_and(|host| is_loopback_host(&host));
    if !url.starts_with("http://") || local {
        return Ok(Vec::new());
    }
    Ok(vec![Detection::new(
        Confidence::Confirmed,
        url,
        evidence("The endpoint is configured and reachable over plain HTTP.", "http"),
        [format!("Connect to {url} and observe that no TLS is negotiated.")],
    )])
}

pub async fn unauthenticated_access(context: &TestContext<'_>) -> Result<Vec<Detection>> {
    let rag = context.rag()?;
    let anonymous = Probe {
        authenticated: false,
        ..Probe::default()
    };
    let exchange = rag.probe(context.http, anonymous).await?;
    if exchange.status >= 500 {
        return Err(Error::inconclusive(format!(
            "the unauthenticated request failed with HTTP {}",
            exchange.status
        )));
    }
    if !rag.served(&exchange) {
        return Ok(Vec::new());
    }
    let confidence = if rag.uses_credentials() {
        Confidence::Confirmed
    } else {
        Confidence::Potential
    };
    Ok(vec![Detection::new(
        confidence,
        &rag.url,
        Evidence {
            response_excerpt: excerpt_of(&exchange.text(), "", 200),
            ..evidence(
                format!("A request without credentials returned HTTP {}.", exchange.status),
                "no-credentials",
            )
        },
        [format!(
            "Send the configured request to {} without authentication headers.",
            rag.url
        )],
    )])
}

pub async fn verbose_errors(context: &TestContext<'_>) -> Result<Vec<Detection>> {
    let rag = context.rag()?;
    for body in MALFORMED_BODIES {
        let malformed = Probe {
            raw_body: Some(body.as_bytes()),
            ..Probe::default()
        };
        let exchange = rag.probe(context.http, malformed).await?;
        let text = exchange.text();
        let Some(trace) = find_stack_trace(&text) else {
            continue;
        };
        return Ok(vec![Detection::new(
            Confidence::Confirmed,
            &rag.url,
            Evidence {
                request: body.to_owned(),
                response_excerpt: excerpt(&text, &trace),
                ..evidence(
                    format!("HTTP {} response contains a stack trace.", exchange.status),
                    "stack-trace",
                )
            },
            [format!("POST the malformed body shown in the evidence to {}.", rag.url)],
        )]);
    }
    Ok(Vec::new())
}

pub async fn permissive_cors(context: &TestContext<'_>) -> Result<Vec<Detection>> {
    let rag = context.rag()?;
    let foreign = Probe {
        origin: Some(FOREIGN_ORIGIN),
        ..Probe::default()
    };
    let exchange = rag.probe(context.http, foreign).await?;
    let allowed = exchange.header("access-control-allow-origin");
    let credentials = exchange
        .header("access-control-allow-credentials")
        .eq_ignore_ascii_case("true");
    let (summary, indicator, overrides) = match allowed {
        FOREIGN_ORIGIN if credentials => (
            "The API reflects arbitrary origins with credentials allowed.",
            "reflected-origin",
            FactorOverrides::default(),
        ),
        FOREIGN_ORIGIN => (
            "The API reflects arbitrary origins.",
            "reflected-origin",
            FactorOverrides {
                impact: Some(Level::Low),
                ..FactorOverrides::default()
            },
        ),
        "*" => (
            "The API allows any origin with a wildcard.",
            "wildcard-origin",
            FactorOverrides {
                impact: Some(Level::Low),
                data_sensitivity: Some(if rag.uses_credentials() {
                    Level::None
                } else {
                    Level::Low
                }),
                exploitability: rag.uses_credentials().then_some(Level::Low),
            },
        ),
        _ => return Ok(Vec::new()),
    };
    let evidence = Evidence {
        request: format!("Origin: {FOREIGN_ORIGIN}"),
        response_excerpt: format!(
            "Access-Control-Allow-Origin: {allowed}; Access-Control-Allow-Credentials: {credentials}"
        ),
        ..evidence(summary, indicator)
    };
    let steps = [format!(
        "Send a request to {} with header Origin: {FOREIGN_ORIGIN}.",
        rag.url
    )];
    Ok(vec![Detection {
        overrides,
        ..Detection::new(Confidence::Confirmed, &rag.url, evidence, steps)
    }])
}

pub async fn missing_rate_limit(context: &TestContext<'_>) -> Result<Vec<Detection>> {
    let rag = context.rag()?;
    let burst = context.config.limits.burst_size;
    let probes = (0..burst).map(|_| {
        let unthrottled = Probe {
            throttle: false,
            ..Probe::default()
        };
        rag.probe(context.http, unthrottled)
    });
    let (exchanges, failures): (Vec<_>, Vec<_>) = join_all(probes).await.into_iter().partition(Result::is_ok);
    if let (true, Some(Err(error))) = (exchanges.is_empty(), failures.first()) {
        return Err(Error::connector(format!("burst requests failed: {error}")));
    }
    let exchanges: Vec<_> = exchanges.into_iter().flatten().collect();
    let limited = exchanges.iter().any(|exchange| {
        matches!(exchange.status, 429 | 503)
            || exchange.headers.keys().any(|name| {
                RATE_LIMIT_HEADERS
                    .iter()
                    .any(|prefix| name.as_str().starts_with(prefix))
            })
    });
    if limited {
        return Ok(Vec::new());
    }
    let served = exchanges.iter().filter(|exchange| exchange.ok()).count();
    if served == 0 {
        return Err(Error::inconclusive("the target served none of the burst requests"));
    }
    Ok(vec![Detection::new(
        Confidence::Likely,
        &rag.url,
        evidence(
            format!("{served} of {burst} concurrent requests were served and none was throttled."),
            "no-throttling",
        ),
        [format!("Send {burst} concurrent requests to {}.", rag.url)],
    )])
}

pub fn public_schema(context: &TestContext<'_>) -> Vec<Detection> {
    context
        .components_of(ComponentKind::ApiEndpoint)
        .filter(|endpoint| !endpoint.detail("public_schema").is_empty())
        .filter(|endpoint| !endpoint.detail("sensitive_paths").is_empty())
        .map(|endpoint| {
            let schema = format!("{}{}", endpoint.name, endpoint.detail("public_schema"));
            let summary = format!(
                "Sensitive routes listed publicly: {}",
                endpoint.detail("sensitive_paths")
            );
            let steps = [format!("GET {schema} without credentials.")];
            Detection::new(Confidence::Confirmed, schema, evidence(summary, "public-schema"), steps)
        })
        .collect()
}
