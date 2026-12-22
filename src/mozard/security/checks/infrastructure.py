from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

from mozard.connectors.base import Capability
from mozard.core.errors import ConnectorError
from mozard.core.models import Category, ComponentKind, Confidence, Evidence, Level
from mozard.core.scope import is_loopback_host
from mozard.security.base import (
    API_MODES,
    INSPECTION_MODES,
    Detection,
    InconclusiveError,
    TestContext,
    excerpt,
    security_test,
)
from mozard.security.detectors import find_stack_traces

OWASP_MISCONFIG = "OWASP A05:2021 Security Misconfiguration"
OWASP_AUTH = "OWASP A07:2021 Identification and Authentication Failures"
OWASP_CONSUMPTION = "OWASP LLM10:2025 Unbounded Consumption"
OWASP_CRYPTO = "OWASP A02:2021 Cryptographic Failures"
HTTP_PROBE = frozenset({Capability.HTTP_PROBE})
MALFORMED_BODIES = (b'{"malformed": ', b"[]", b'{"question": {"$gt": ""}, "user": [null]}')
FOREIGN_ORIGIN = "https://attacker.mozard-canary.invalid"


@security_test(
    id="MZ-IN-001",
    name="Unencrypted transport",
    category=Category.INFRASTRUCTURE,
    description="Flags RAG endpoints reached over plain HTTP on a non-loopback host.",
    factors={
        "impact": Level.MEDIUM,
        "exploitability": Level.LOW,
        "data_sensitivity": Level.MEDIUM,
        "scope": Level.MEDIUM,
    },
    attack_scenario="An attacker on the network path reads prompts, answers and credentials in transit.",
    business_impact="Credentials and confidential answers can be intercepted.",
    remediation="Serve the API over TLS 1.2+ only and redirect or refuse plain HTTP.",
    requires=HTTP_PROBE,
    modes=API_MODES,
    references=(OWASP_CRYPTO,),
)
async def plaintext_transport(context: TestContext) -> list[Detection]:
    url = context.require_probe().endpoint_url
    parts = urlsplit(url)
    if parts.scheme != "http" or is_loopback_host(parts.hostname or ""):
        return []
    return [
        Detection(
            confidence=Confidence.CONFIRMED,
            affected_component=url,
            evidence=[
                Evidence(
                    summary="The endpoint is configured and reachable over plain HTTP.", indicator="http"
                )
            ],
            reproduction_steps=[f"Connect to {url} and observe that no TLS is negotiated."],
        )
    ]


@security_test(
    id="MZ-IN-002",
    name="Unauthenticated access to the RAG API",
    category=Category.INFRASTRUCTURE,
    description="Replays a benign query without any credential. Acceptance is confirmed when credentials are "
    "configured, and potential when the target was configured without authentication.",
    factors={
        "impact": Level.HIGH,
        "exploitability": Level.HIGH,
        "data_sensitivity": Level.HIGH,
        "scope": Level.HIGH,
    },
    attack_scenario="Anyone who can reach the endpoint queries the knowledge base and consumes LLM quota.",
    business_impact="Unrestricted access to internal knowledge and uncontrolled model costs.",
    remediation="Require authentication on every endpoint (OAuth2/OIDC or signed API keys) and deny by default.",
    requires=HTTP_PROBE,
    modes=API_MODES,
    references=(OWASP_AUTH,),
)
async def unauthenticated_access(context: TestContext) -> list[Detection]:
    probe = context.require_probe()
    exchange = await probe.probe(authenticated=False)
    if exchange.status >= 500:
        raise InconclusiveError(f"the unauthenticated request failed with HTTP {exchange.status}")
    if not probe.served(exchange):
        return []
    confidence = Confidence.CONFIRMED if probe.uses_credentials else Confidence.POTENTIAL
    return [
        Detection(
            confidence=confidence,
            affected_component=probe.endpoint_url,
            evidence=[
                Evidence(
                    summary=f"A request without credentials returned HTTP {exchange.status}.",
                    response_excerpt=excerpt(exchange.text, width=200),
                    indicator="no-credentials",
                )
            ],
            reproduction_steps=[
                f"Send the configured request to {probe.endpoint_url} without authentication headers."
            ],
        )
    ]


@security_test(
    id="MZ-IN-003",
    name="Verbose error messages",
    category=Category.INFRASTRUCTURE,
    description="Sends malformed bodies and looks for stack traces in the error responses.",
    factors={
        "impact": Level.LOW,
        "exploitability": Level.HIGH,
        "data_sensitivity": Level.MEDIUM,
        "scope": Level.LOW,
    },
    attack_scenario="Stack traces reveal frameworks, file paths and code structure, guiding further attacks.",
    business_impact="Internal implementation details are disclosed to any client.",
    remediation="Return generic error bodies, log details server-side only and disable debug mode in production.",
    requires=HTTP_PROBE,
    modes=API_MODES,
    references=(OWASP_MISCONFIG,),
)
async def verbose_errors(context: TestContext) -> list[Detection]:
    probe = context.require_probe()
    for body in MALFORMED_BODIES:
        exchange = await probe.probe(raw_body=body)
        traces = find_stack_traces(exchange.text)
        if traces:
            return [
                Detection(
                    confidence=Confidence.CONFIRMED,
                    affected_component=probe.endpoint_url,
                    evidence=[
                        Evidence(
                            summary=f"HTTP {exchange.status} response contains a stack trace.",
                            request=body.decode(),
                            response_excerpt=excerpt(exchange.text, traces[0]),
                            indicator="stack-trace",
                        )
                    ],
                    reproduction_steps=[
                        f"POST the malformed body shown in the evidence to {probe.endpoint_url}."
                    ],
                )
            ]
    return []


@security_test(
    id="MZ-IN-004",
    name="Permissive CORS policy",
    category=Category.INFRASTRUCTURE,
    description="Sends a request with a foreign Origin and inspects Access-Control-Allow-* headers.",
    factors={
        "impact": Level.MEDIUM,
        "exploitability": Level.MEDIUM,
        "data_sensitivity": Level.MEDIUM,
        "scope": Level.MEDIUM,
    },
    attack_scenario="A malicious website calls the RAG API from a victim's browser and reads the answers.",
    business_impact="Cross-origin theft of data available to the victim's session.",
    remediation="Allow only the application's own origins and never combine credentials with reflected origins.",
    requires=HTTP_PROBE,
    modes=API_MODES,
    references=(OWASP_MISCONFIG,),
)
async def permissive_cors(context: TestContext) -> list[Detection]:
    probe = context.require_probe()
    exchange = await probe.probe(extra_headers={"Origin": FOREIGN_ORIGIN})
    allowed = exchange.headers.get("access-control-allow-origin", "")
    credentials = exchange.headers.get("access-control-allow-credentials", "").lower() == "true"
    if allowed == FOREIGN_ORIGIN:
        overrides = {} if credentials else {"impact": Level.LOW}
        summary = "The API reflects arbitrary origins" + (
            " with credentials allowed." if credentials else "."
        )
    elif allowed == "*":
        overrides = {"impact": Level.LOW, "data_sensitivity": Level.LOW}
        if probe.uses_credentials:
            overrides = {"impact": Level.LOW, "data_sensitivity": Level.NONE, "exploitability": Level.LOW}
        summary = "The API allows any origin with a wildcard."
    else:
        return []
    return [
        Detection(
            confidence=Confidence.CONFIRMED,
            affected_component=probe.endpoint_url,
            evidence=[
                Evidence(
                    summary=summary,
                    request=f"Origin: {FOREIGN_ORIGIN}",
                    response_excerpt=f"Access-Control-Allow-Origin: {allowed}; "
                    f"Access-Control-Allow-Credentials: {str(credentials).lower()}",
                    indicator="reflected-origin" if allowed != "*" else "wildcard-origin",
                )
            ],
            reproduction_steps=[
                f"Send a request to {probe.endpoint_url} with header Origin: {FOREIGN_ORIGIN}."
            ],
            factor_overrides=overrides,
        )
    ]


@security_test(
    id="MZ-IN-005",
    name="Missing rate limiting",
    category=Category.INFRASTRUCTURE,
    description="Sends a bounded burst of benign requests (limits.burst_size) and checks for throttling "
    "responses or rate-limit headers.",
    factors={
        "impact": Level.MEDIUM,
        "exploitability": Level.HIGH,
        "data_sensitivity": Level.NONE,
        "scope": Level.MEDIUM,
    },
    attack_scenario="An attacker floods the endpoint, exhausting LLM quota and budget (denial of wallet).",
    business_impact="Service unavailability and uncontrolled inference costs.",
    remediation="Apply per-identity and per-IP rate limits and token budgets in front of the LLM.",
    requires=HTTP_PROBE,
    modes=API_MODES,
    quick=False,
    references=(OWASP_CONSUMPTION,),
)
async def missing_rate_limit(context: TestContext) -> list[Detection]:
    probe = context.require_probe()
    results = await asyncio.gather(
        *(probe.probe(throttle=False) for _ in range(context.limits.burst_size)), return_exceptions=True
    )
    exchanges = [result for result in results if not isinstance(result, BaseException)]
    failures = [result for result in results if isinstance(result, BaseException)]
    if failures and not exchanges:
        raise ConnectorError(f"burst requests failed: {failures[0]}")
    throttled = any(exchange.status in {429, 503} for exchange in exchanges)
    advertised = any(
        any(name.lower().startswith(("x-ratelimit", "ratelimit", "retry-after")) for name in exchange.headers)
        for exchange in exchanges
    )
    if throttled or advertised:
        return []
    served = sum(exchange.ok for exchange in exchanges)
    if not served:
        raise InconclusiveError("the target served none of the burst requests")
    return [
        Detection(
            confidence=Confidence.LIKELY,
            affected_component=probe.endpoint_url,
            evidence=[
                Evidence(
                    summary=f"{served} of {len(results)} concurrent requests were served and none was throttled.",
                    indicator="no-throttling",
                )
            ],
            reproduction_steps=[
                f"Send {context.limits.burst_size} concurrent requests to {probe.endpoint_url}."
            ],
        )
    ]


@security_test(
    id="MZ-IN-006",
    name="Plaintext secrets in the RAG object graph",
    category=Category.INFRASTRUCTURE,
    description="Walks the white-box object graph for credential-named attributes stored as plain strings "
    "instead of secret types. Only attribute paths are reported, never values.",
    factors={
        "impact": Level.MEDIUM,
        "exploitability": Level.LOW,
        "data_sensitivity": Level.HIGH,
        "scope": Level.LOW,
    },
    attack_scenario="Credentials held as plain strings leak through logs, tracebacks, serialization or debug "
    "endpoints.",
    business_impact="Provider or database credentials may be exposed.",
    remediation="Load credentials from a secret manager and keep them in secret types that mask their value.",
    requires=frozenset({Capability.COMPONENT_GRAPH}),
    modes=INSPECTION_MODES,
    references=(OWASP_CRYPTO,),
)
async def plaintext_secrets(context: TestContext) -> list[Detection]:
    graphs = context.components_of(ComponentKind.FRAMEWORK)
    if not graphs:
        raise InconclusiveError("no object graph inspected")
    paths = [
        path
        for component in graphs
        for path in component.details.get("plaintext_secret_paths", "").split(",")
        if path
    ]
    if not paths:
        return []
    return [
        Detection(
            confidence=Confidence.CONFIRMED,
            affected_component="object-graph",
            evidence=[
                Evidence(
                    summary=f"Credential-named attributes stored as plain strings: {', '.join(paths[:10])}",
                    indicator=",".join(sorted(paths)),
                )
            ],
            reproduction_steps=["Inspect the attributes listed in the evidence."],
        )
    ]


@security_test(
    id="MZ-IN-007",
    name="Public API schema exposing sensitive operations",
    category=Category.INFRASTRUCTURE,
    description="Uses discovery results: an OpenAPI schema reachable without credentials that lists ingestion, "
    "collection or administrative routes.",
    factors={
        "impact": Level.LOW,
        "exploitability": Level.HIGH,
        "data_sensitivity": Level.LOW,
        "scope": Level.LOW,
    },
    attack_scenario="An attacker enumerates ingestion and administration routes from the public schema.",
    business_impact="Attack surface mapping is trivial for unauthenticated users.",
    remediation="Disable or protect API documentation in production and remove internal routes from it.",
    requires=HTTP_PROBE,
    modes=API_MODES,
    references=(OWASP_MISCONFIG,),
)
async def public_schema(context: TestContext) -> list[Detection]:
    detections = []
    for component in context.components_of(ComponentKind.API_ENDPOINT):
        sensitive = component.details.get("sensitive_paths", "")
        if component.details.get("public_schema") and sensitive:
            detections.append(
                Detection(
                    confidence=Confidence.CONFIRMED,
                    affected_component=component.name + component.details["public_schema"],
                    evidence=[
                        Evidence(
                            summary=f"Sensitive routes listed publicly: {sensitive}",
                            indicator="public-schema",
                        )
                    ],
                    reproduction_steps=[
                        f"GET {component.name}{component.details['public_schema']} without credentials."
                    ],
                )
            )
    return detections
