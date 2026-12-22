use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue, RETRY_AFTER};
use reqwest::{Method, redirect};
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::time::Instant;

use crate::VERSION;
use crate::config::LimitsConfig;
use crate::error::{Error, ErrorKind, Result};
use crate::redact::{LogLevel, log_event};
use crate::scope::{PinnedResolver, ScopeGuard, WEB_SCHEMES};

const MAX_RETRY_DELAY_SECONDS: f64 = 10.0;

pub struct HttpExchange {
    method: Method,
    url: String,
    pub status: u16,
    pub headers: HeaderMap,
    body: Vec<u8>,
}

impl HttpExchange {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> Result<Value> {
        serde_json::from_slice(&self.body)
            .map_err(|_| Error::connector(format!("{} {} returned non-JSON content", self.method, self.url)))
    }

    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
    }
}

#[derive(Clone)]
pub enum Body {
    Empty,
    Json(Value),
    Raw(&'static [u8]),
}

const PRIVATE_AUTHORITY_HINT: &str = "to trust a private certificate authority, set SSL_CERT_FILE to its PEM file";

pub struct Request {
    pub method: Method,
    pub url: String,
    pub headers: HeaderMap,
    pub body: Body,
    pub retry: bool,
    pub throttle: bool,
}

impl Request {
    pub fn new(method: Method, url: impl Into<String>) -> Self {
        Self {
            method,
            url: url.into(),
            headers: HeaderMap::new(),
            body: Body::Empty,
            retry: true,
            throttle: true,
        }
    }

    pub fn headers(mut self, headers: HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    pub fn body(mut self, body: Body) -> Self {
        self.body = body;
        self
    }

    pub fn retry(mut self, retry: bool) -> Self {
        self.retry = retry;
        self
    }

    pub fn throttle(mut self, throttle: bool) -> Self {
        self.throttle = throttle;
        self
    }
}

pub struct HttpClient {
    pub guard: Arc<ScopeGuard>,
    pub limits: LimitsConfig,
    client: reqwest::Client,
    sent: AtomicU64,
    unlimited: AtomicBool,
    slots: Semaphore,
    next_slot: Mutex<Instant>,
}

fn describe(error: &reqwest::Error) -> String {
    if let Some(refusal) = certificate_refusal(error) {
        return format!("TLS certificate refused ({refusal}); {PRIVATE_AUTHORITY_HINT}");
    }
    let reason = if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connection failed"
    } else {
        "transport error"
    };
    reason.to_owned()
}

fn certificate_refusal(error: &reqwest::Error) -> Option<&rustls::Error> {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = cause {
        let wrapped = current
            .downcast_ref::<std::io::Error>()
            .and_then(|error| error.get_ref())
            .map(|inner| inner as &(dyn std::error::Error + 'static));
        let candidate = wrapped.unwrap_or(current);
        if let Some(refusal @ rustls::Error::InvalidCertificate(_)) = candidate.downcast_ref() {
            return Some(refusal);
        }
        cause = if wrapped.is_some() { wrapped } else { current.source() };
    }
    None
}

impl HttpClient {
    pub fn new(guard: ScopeGuard, limits: LimitsConfig, proxy: Option<&str>) -> Result<Self> {
        let guard = Arc::new(guard);
        let mut builder = reqwest::Client::builder()
            .user_agent(format!("mozard/{VERSION}"))
            .timeout(Duration::from_secs_f64(limits.timeout_seconds))
            .redirect(redirect::Policy::none())
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(limits.concurrency)
            .no_proxy();
        builder = match proxy {
            Some(url) => builder.proxy(
                reqwest::Proxy::all(url).map_err(|error| Error::configuration(format!("invalid proxy: {error}")))?,
            ),
            None => builder.dns_resolver(Arc::new(PinnedResolver(Arc::clone(&guard)))),
        };
        let client = builder
            .build()
            .map_err(|error| Error::configuration(format!("cannot start the HTTP client: {error}")))?;
        Ok(Self {
            guard,
            client,
            sent: AtomicU64::new(0),
            unlimited: AtomicBool::new(false),
            slots: Semaphore::new(limits.concurrency),
            next_slot: Mutex::new(Instant::now()),
            limits,
        })
    }

    pub fn requests_sent(&self) -> u64 {
        self.sent.load(Ordering::Relaxed)
    }

    pub fn lift_budget(&self) {
        self.unlimited.store(true, Ordering::Relaxed);
    }

    pub async fn send(&self, request: Request) -> Result<HttpExchange> {
        self.guard.check(&request.url, &WEB_SCHEMES).await?;
        let retries = if request.retry { self.limits.max_retries } else { 0 };
        let mut attempt = 0;
        loop {
            attempt += 1;
            let last = attempt > retries;
            self.consume_budget()?;
            let outcome = if request.throttle {
                self.throttle().await;
                let _slot = self.slots.acquire().await;
                self.transfer(&request).await?
            } else {
                self.transfer(&request).await?
            };
            match outcome {
                Err(error) if last => {
                    return Err(Error::connector(format!(
                        "{} {} failed: {}",
                        request.method,
                        request.url,
                        describe(&error)
                    )));
                }
                Err(_) => tokio::time::sleep(Duration::from_secs_f64(0.2 * f64::from(1 << attempt))).await,
                Ok(exchange) => {
                    log_event(
                        LogLevel::Debug,
                        "http exchange",
                        &[
                            ("method", request.method.as_str().into()),
                            ("url", request.url.as_str().into()),
                            ("status", exchange.status.into()),
                        ],
                    );
                    if last || !matches!(exchange.status, 429 | 502 | 503 | 504) {
                        return Ok(exchange);
                    }
                    tokio::time::sleep(retry_delay(&exchange, attempt)).await;
                }
            }
        }
    }

    fn consume_budget(&self) -> Result<()> {
        let maximum = self.limits.max_requests;
        let unlimited = self.unlimited.load(Ordering::Relaxed);
        self.sent
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |sent| {
                (unlimited || sent < maximum).then_some(sent + 1)
            })
            .map(|_| ())
            .map_err(|_| Error::new(ErrorKind::Budget, format!("request budget of {maximum} exhausted")))
    }

    async fn throttle(&self) {
        let interval = Duration::from_secs_f64(1.0 / self.limits.requests_per_second);
        let slot = {
            let mut next = self.next_slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            let slot = (*next).max(Instant::now());
            *next = slot + interval;
            slot
        };
        tokio::time::sleep_until(slot).await;
    }

    async fn transfer(&self, request: &Request) -> Result<std::result::Result<HttpExchange, reqwest::Error>> {
        let mut builder = self
            .client
            .request(request.method.clone(), &request.url)
            .headers(request.headers.clone());
        builder = match &request.body {
            Body::Empty => builder,
            Body::Raw(bytes) => builder.body(*bytes),
            Body::Json(value) => {
                if !request.headers.contains_key(CONTENT_TYPE) {
                    builder = builder.header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                }
                builder.body(value.to_string())
            }
        };
        let mut response = match builder.send().await {
            Ok(response) => response,
            Err(error) => return Ok(Err(error)),
        };
        let limit = self.limits.max_response_bytes;
        if let Some(declared) = response.content_length().filter(|length| *length > limit as u64) {
            return Err(Error::connector(format!(
                "{} announced {declared} bytes, above the {limit} bytes limit",
                request.url
            )));
        }
        let mut body = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) if body.len() + chunk.len() > limit => {
                    return Err(Error::connector(format!(
                        "{} exceeded the {limit} bytes response limit",
                        request.url
                    )));
                }
                Ok(Some(chunk)) => body.extend_from_slice(&chunk),
                Ok(None) => break,
                Err(error) => return Ok(Err(error)),
            }
        }
        Ok(Ok(HttpExchange {
            method: request.method.clone(),
            url: request.url.clone(),
            status: response.status().as_u16(),
            headers: std::mem::take(response.headers_mut()),
            body,
        }))
    }
}

fn retry_delay(exchange: &HttpExchange, attempt: u32) -> Duration {
    let announced = exchange
        .headers
        .get(RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u32>().ok())
        .map(f64::from);
    let delay = announced.unwrap_or_else(|| 0.5 * f64::from(1 << attempt));
    Duration::from_secs_f64(delay.min(MAX_RETRY_DELAY_SECONDS))
}
