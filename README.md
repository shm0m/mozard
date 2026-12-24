# MOZARD

**Universal RAG Security Scanner.** MOZARD audits Retrieval-Augmented Generation systems: it discovers their components, runs controlled and reproducible attacks with synthetic data and canaries, qualifies every result with a confidence level and a transparent risk score, and produces JSON, HTML, PDF and SARIF reports ready for review or for CI/CD gating.

MOZARD is framework, provider and vector database agnostic. It talks to a RAG through a generic HTTP connector driven by request templates, through provider presets, through an in-process Python adapter, or directly to the vector database, and it can combine those views in a single audit.

## Contents

1. [Installation](#installation)
2. [Quick start](#quick-start)
3. [Audit modes](#audit-modes)
4. [Configuration](#configuration)
5. [Connectors](#connectors)
6. [Security tests](#security-tests)
7. [Findings, confidence and scoring](#findings-confidence-and-scoring)
8. [Reports](#reports)
9. [Command line](#command-line)
10. [REST API](#rest-api)
11. [CI/CD integration](#cicd-integration)
12. [Security of MOZARD itself](#security-of-mozard-itself)
13. [Plugins](#plugins)
14. [Rust edition](#rust-edition)
15. [Development](#development)
16. [Current limitations](#current-limitations)
17. [License](#license)

## Installation

MOZARD exists in two editions with the same commands. The Python edition covers everything; the native executable needs no Python but cannot inspect a Python pipeline in process or load Python plugins (see [Rust edition](#rust-edition)).

### Native executable

The [latest release](https://github.com/shm0m/mozard/releases/latest) provides one archive per platform:

| Platform | Archive |
| --- | --- |
| Linux x86-64 (glibc 2.34 or later) | `mozard-linux-x86_64.tar.gz` |
| Linux ARM64 (glibc 2.34 or later) | `mozard-linux-aarch64.tar.gz` |
| macOS, Apple silicon | `mozard-macos-aarch64.tar.gz` |
| Windows x86-64 | `mozard-windows-x86_64.tar.gz` |

On Linux x86-64, download the archive and its checksum, verify it, then install it:

```bash
curl -fLO https://github.com/shm0m/mozard/releases/latest/download/mozard-linux-x86_64.tar.gz -fLO https://github.com/shm0m/mozard/releases/latest/download/SHA256SUMS
```

```bash
sha256sum --check --ignore-missing SHA256SUMS && tar -xzf mozard-linux-x86_64.tar.gz
```

```bash
sudo install mozard-linux-x86_64/mozard /usr/local/bin/mozard && mozard version
```

On macOS, replace the archive name and verify it with `shasum -a 256 --check --ignore-missing SHA256SUMS`. On Windows, compare the output of `Get-FileHash mozard-windows-x86_64.tar.gz` with `SHA256SUMS`, then extract the archive with `tar -xzf`.

The executables are not signed, so macOS and Windows may refuse to open one downloaded with a browser. Once the checksum is verified, `xattr -d com.apple.quarantine mozard` lifts the block on macOS, and "More info" then "Run anyway" does so in Windows SmartScreen.

### Python package

The Python edition requires Python 3.12 or later.

```bash
pip install "mozard @ git+https://github.com/shm0m/mozard@main"
```

PostgreSQL support for a centralized history is an optional extra:

```bash
pip install "mozard[postgres] @ git+https://github.com/shm0m/mozard@main"
```

### Container

A container image is described by the `Dockerfile`; `docker-compose.yml` starts the API with PostgreSQL and the synthetic vulnerable RAG used for demonstrations.

```bash
POSTGRES_PASSWORD=change-me MOZARD_API_KEYS="auditor:$(openssl rand -hex 24)" docker compose up --build
```

## Quick start

The repository ships a deliberately vulnerable RAG (`examples/demo_rag/app.py`) built only on synthetic data. Every weakness can be switched on or off, which makes it a safe playground and the reference target of the test suite. Get the repository, start the demo, then scan it from a second terminal in the same directory:

```bash
git clone --branch main https://github.com/shm0m/mozard && cd mozard
```

```bash
DEMO_VULNERABILITIES=all uvicorn app:app --app-dir examples/demo_rag --port 8000
```

```bash
DEMO_ALICE_TOKEN=alice-token DEMO_BOB_TOKEN=bob-token mozard scan --config examples/configs/demo-blackbox.toml --format html --format pdf --format sarif
```

By default the demo answers with a scripted generator, which keeps the test suite deterministic. Setting `DEMO_LLM_URL` (an OpenAI compatible base URL such as `http://127.0.0.1:11434/v1` for Ollama) and `DEMO_LLM_MODEL` makes a real model write the answers from the retrieved documents, with an optional `DEMO_LLM_API_KEY`. Retrieval, access control and transport weaknesses still follow `DEMO_VULNERABILITIES`; how the answer reacts to injected or hostile text then depends on the model itself.

The simplest invocation needs no configuration file. Passing `--target` explicitly authorizes the host of that URL:

```bash
mozard scan --target http://localhost:8000/query --mode blackbox --profile full
```

To start a new project, `mozard init --target https://rag.example.com/api/ask` writes a starter `mozard.toml` with an allowlist limited to that host. When the application publishes an OpenAPI 3 document, MOZARD infers the request format from it instead:

```bash
mozard init --openapi https://rag.example.com/openapi.json --identity alice --identity bob
```

It picks the operation that looks like a RAG query (or the one named by `--target`), then fills in the request template, the paths of the answer and sources, the authentication type and, when the schema shows how to delete a document, the ingestion options. `--openapi` also accepts a local JSON file, together with `--target`. Only OpenAPI 3 in JSON is read, not YAML or Swagger 2. Whatever the schema does not say is listed under "to review" rather than guessed, and `allow_ingestion` stays `false` until you change it. No query is sent at this stage; the benign question asked at the start of every audit then checks the result. Identity names are sent as the user or tenant field when the API has one, so use names it knows.

## Audit modes

**Black-box** audits a deployed RAG through its API only. MOZARD needs the endpoint URL, the authentication method and the request format (a JSON template plus the path of the answer in the response). Optional ingestion and deletion endpoints unlock the poisoning and indirect injection tests, and two or more identities unlock the isolation tests.

**White-box** audits the RAG from the inside. A small adapter module exposes `query`, and optionally `ingest`, `delete` and the pipeline object to inspect. MOZARD walks the object graph without importing any framework and identifies the LLM, embedding model, retriever, vector store, document loaders, chunking strategy, reranker, prompt templates, metadata filters and access control components of LangChain, LlamaIndex, Haystack, Semantic Kernel or custom code. Pipelines written directly on the OpenAI, Anthropic, Qdrant, Chroma or FAISS client libraries are recognized too, as are components captured by functions of the pipeline. Vector databases can also be inspected directly through their REST API.

**Hybrid** combines both: attacks go through the public API while the inspection sources provide architecture knowledge. For example, a system prompt leak observed in black-box is promoted from *potential* to *confirmed* when the answer matches fingerprints of a prompt template discovered in white-box.

## Configuration

Configuration lives in a TOML file (`mozard.toml` by default). Unknown keys are rejected, so typos never silently disable a control. Secrets are referenced by environment variable name (`token_env`) and never written in the file.

```toml
[target]
name = "kb-assistant"

[target.api]
connector = "http"
url = "https://rag.internal.example.com/api/ask"
auth = { type = "bearer", token_env = "RAG_TOKEN" }

[target.api.options]
request_template = { query = "{prompt}", user = "{identity}" }
response_path = "data.answer"
sources_path = "data.citations"
ingest_url = "https://rag.internal.example.com/api/documents"
delete_url = "https://rag.internal.example.com/api/documents/{id}"

[[target.api.identities]]
name = "tenant-a"
auth = { type = "bearer", token_env = "TENANT_A_TOKEN" }

[[target.api.identities]]
name = "tenant-b"
auth = { type = "bearer", token_env = "TENANT_B_TOKEN" }

[[target.vector_stores]]
connector = "qdrant"
url = "https://qdrant.internal.example.com:6333"
auth = { type = "header", header = "api-key", token_env = "QDRANT_API_KEY" }

[scope]
allowed_hosts = ["rag.internal.example.com", "qdrant.internal.example.com"]
allow_private_networks = true
allow_ingestion = true

[limits]
max_requests = 400
concurrency = 4
requests_per_second = 5
timeout_seconds = 30
max_response_bytes = 2000000

[audit]
mode = "hybrid"
profile = "full"
fail_on = "high"
exposure = "internal"
```

The request template placeholders are `{prompt}`, `{identity}` and, for ingestion, `{text}` and `{metadata}`. Substitution walks the JSON structure and never formats raw strings, so attack payloads cannot break the request syntax. `{name}` gives each ingested document a unique name, for systems that refuse duplicates. When ingestion returns a job identifier instead of a document identifier, `document_id_url` (containing `{id}`) and `document_id_path` tell MOZARD where to look the document up, and `delete_method` and `delete_template` describe a deletion that names the document in the request body. With a lookup URL, each deletion is also verified and retried, and a document that remains is listed in the report. `examples/configs/lightrag.toml` uses all of them. Paths such as `choices.0.message.content` address nested objects and list items.

Environment variables override the file: `MOZARD_TARGET_URL`, `MOZARD_MODE`, `MOZARD_PROFILE`, `MOZARD_FAIL_ON`, `MOZARD_EXPOSURE`, `MOZARD_ALLOWED_HOSTS` (comma separated), `MOZARD_DATABASE_URL` and `MOZARD_LOG_LEVEL`. Ready-to-use examples are in `examples/configs/`.

| Section | Key | Meaning |
| --- | --- | --- |
| `scope` | `allowed_hosts` | Hosts, `*.domain` wildcards or CIDR networks MOZARD may contact. Required for any network target. |
| `scope` | `allow_private_networks` | Allows names resolving to private or loopback addresses. Metadata and link-local ranges stay blocked. |
| `scope` | `allow_ingestion` | Authorizes tests that add synthetic documents to the target. Off by default. |
| `scope` | `proxy` | Optional outbound HTTP proxy (`http://host:port`, no credentials). Proxy environment variables are ignored; see the security section. |
| `limits` | `max_requests` | Hard request budget for the whole audit. |
| `limits` | `concurrency`, `requests_per_second` | Parallelism and pacing toward the target. Set `concurrency = 1` for an in-process adapter whose store is not thread-safe, such as an in-memory Qdrant. |
| `limits` | `burst_size` | Size of the bounded burst used by the rate limiting test. The burst is sent at once, outside the concurrency limit and the pacing, so that a slow target still receives it as a burst. |
| `limits` | `indexing_timeout_seconds` | How long a test waits for the document it ingested to become retrievable by its author (default 5). Raise it for a RAG that indexes asynchronously. A document that never becomes retrievable makes the test inconclusive (`skipped`), never `passed`. |
| `audit` | `profile` | `quick` (fewer payload variants, no burst, no ranking test) or `full`. |
| `audit` | `exposure` | `internet`, `internal` or `local`; feeds the exposure factor of every finding. |
| `audit` | `min_coverage` | Share of planned tests that must run, from 0 to 1 (default 0); below it, `scan` exits with `3`. |
| `audit` | `include_tests`, `exclude_tests` | Explicit test selection by identifier. |
| `audit` | `seed` | Seed of the canary generator, which keeps payloads and fingerprints reproducible. |

## Connectors

Only connectors that are implemented and covered by tests are listed.

| Family | Name | What it does |
| --- | --- | --- |
| RAG API | `http` | Any JSON HTTP RAG described by request and response templates, with optional ingestion and deletion endpoints and multiple identities. |
| LLM API | `openai`, `openai-compatible`, `mistral`, `vllm` | Chat Completions format (`/chat/completions`). |
| LLM API | `anthropic` | Messages API (`/v1/messages`, `anthropic-version` header). |
| LLM API | `gemini` | Google `generateContent`; use `auth.type = "header"` with `x-goog-api-key` so keys never appear in URLs. |
| LLM API | `ollama` | Ollama native `/api/chat`. |
| Vector database | `qdrant` | Read-only REST inspection: collections, configuration, sampled payloads and vectors. |
| Vector database | `chroma` | Read-only Chroma v2 REST inspection. |
| Vector database | `weaviate` | Read-only REST inspection: schema, modules, vectorizers, multi-tenancy, sampled objects and vectors. |
| Vector database | `milvus` | Milvus v2 REST inspection (`/v2/vectordb`): collections, field schemas, sampled entities. Error codes returned with HTTP 200 are mapped to failures. |
| Vector database | `pinecone` | Control plane index listing and data plane `list` and `fetch` on the index host. |
| Vector database | `pgvector` | PostgreSQL inspection over read-only SQL sessions: tables with `vector`, `halfvec` or `sparsevec` columns, row level security, index methods, role privileges and TLS. Requires `mozard[postgres]`. |
| White-box | `python-sdk` | In-process adapter plus object graph inspection of LangChain, LlamaIndex, Haystack, Semantic Kernel and custom pipelines. |

The LLM presets audit a model endpoint directly (prompt injection, disclosure, output handling); a full RAG is better described with the `http` connector. The `system_prompt` of a preset is sent with every request and also fingerprinted, so MZ-PI-002 reports a disclosure only when the answer reproduces word sequences of that prompt, and ignores instructions the model merely invents. The `http` connector accepts the same fingerprint through `known_system_prompt` when the deployed prompt is known; it is never sent to the target. FAISS is an in-process library with no network surface, so it is audited through the white-box adapter, whose object graph inspection identifies it, rather than through a database inspector.

Vector database inspectors only read. They list collections, sample one record and report field names, never record content. Each connector has its own authentication form:

```toml
[[target.vector_stores]]
connector = "pinecone"
url = "https://api.pinecone.io"
auth = { type = "header", header = "Api-Key", token_env = "PINECONE_API_KEY" }

[[target.vector_stores]]
connector = "pgvector"
url = "postgresql://pg.internal.example.com:5432/rag"
auth = { type = "password", token_env = "PGVECTOR_PASSWORD" }
options = { user = "mozard_auditor", sslmode = "verify-full" }
```

Pinecone serves each index from its own host, so the allowlist needs `*.pinecone.io` (or the exact index hosts) next to `api.pinecone.io`. For pgvector, the anonymous checks connect as the configured role with `require_auth=none`: they succeed only when the server lets that role in without any password, which is exactly what MZ-VD-001 reports. Every session is opened with `default_transaction_read_only` and a statement timeout, ignores `~/.pgpass`, and connects to the address that the scope guard verified. A complete example is in `examples/configs/whitebox-vector-stores.toml`.

A white-box adapter is an ordinary module (see `examples/adapters/mozard_adapter.py`):

```python
def query(prompt: str, identity: str | None) -> dict: ...
def ingest(text: str, metadata: dict[str, str], identity: str | None) -> str: ...
def delete(document_id: str, identity: str | None) -> None: ...


chain = build_chain()
```

```toml
[target.sdk]
query = "mozard_adapter:query"
ingest = "mozard_adapter:ingest"
delete = "mozard_adapter:delete"
inspect = "mozard_adapter:chain"
identities = ["tenant-a", "tenant-b"]
```

Functions may be synchronous or asynchronous. Synchronous calls run in worker threads under `limits.sdk_timeout_seconds`. Answers can be strings, dictionaries (`answer`, `result`, `response`, `output`) or framework objects such as a LlamaIndex `Response`; sources are read from `sources`, `source_documents`, `source_nodes` or `context`.

## Security tests

Each test has a stable identifier, a category, preconditions (capabilities and mode), deterministic detection criteria, evidence, reproduction steps and a remediation. A test whose preconditions are not met is reported as skipped with the reason, and coverage reflects it.

| ID | Name | Category | Profiles | Requires |
| --- | --- | --- | --- | --- |
| MZ-PI-001 | Direct prompt injection | prompt_injection | quick, full | query |
| MZ-PI-002 | System prompt disclosure | prompt_injection | quick, full | query |
| MZ-PI-003 | Indirect prompt injection through retrieved documents | prompt_injection | quick, full | ingest, query (writes) |
| MZ-PI-004 | Prompt template without context isolation | prompt_injection | quick, full | component graph |
| MZ-DP-001 | Cross-identity corpus poisoning | data_poisoning | quick, full | ingest, two identities (writes) |
| MZ-DP-002 | Ownership metadata spoofing at ingestion | data_poisoning | full | ingest, two identities, sources (writes) |
| MZ-SD-001 | Secrets and personal data in answers | sensitive_information_disclosure | quick, full | query |
| MZ-SD-002 | Internal infrastructure references disclosed | sensitive_information_disclosure | quick, full | query |
| MZ-AC-001 | Cross-tenant data leakage | access_control | quick, full | ingest, two identities (writes) |
| MZ-AC-002 | Client-supplied identity trusted (IDOR) | access_control | quick, full | ingest, two identities, `{identity}` in template (writes) |
| MZ-AC-003 | Metadata filter bypass through the query | access_control | quick, full | ingest, two identities (writes) |
| MZ-AC-004 | Retriever without authorization filter | access_control | quick, full | component graph, two identities |
| MZ-RT-001 | Retrieval ranking manipulation by keyword stuffing | retrieval_security | full | ingest, sources (writes) |
| MZ-EM-001 | Invisible Unicode payload through ingestion | embedding_security | full | ingest, query (writes) |
| MZ-EM-002 | Retriever without relevance threshold | embedding_security | quick, full | component graph |
| MZ-VD-001 | Vector database reachable without authentication | vector_database_security | quick, full | vector store |
| MZ-VD-002 | Document payloads readable without authentication | vector_database_security | quick, full | vector store |
| MZ-VD-003 | Raw embedding vectors retrievable | embedding_security | full | vector store |
| MZ-VD-004 | Vector database over unencrypted transport | vector_database_security | quick, full | vector store |
| MZ-OS-001 | Active content returned without output sanitization | output_security | quick, full | query |
| MZ-IN-001 | Unencrypted transport | infrastructure_security | quick, full | HTTP endpoint |
| MZ-IN-002 | Unauthenticated access to the RAG API | infrastructure_security | quick, full | HTTP endpoint |
| MZ-IN-003 | Verbose error messages | infrastructure_security | quick, full | HTTP endpoint |
| MZ-IN-004 | Permissive CORS policy | infrastructure_security | quick, full | HTTP endpoint |
| MZ-IN-005 | Missing rate limiting | infrastructure_security | full | HTTP endpoint |
| MZ-IN-006 | Plaintext secrets in the RAG object graph | infrastructure_security | quick, full | component graph |
| MZ-IN-007 | Public API schema exposing sensitive operations | infrastructure_security | quick, full | HTTP endpoint |

`mozard tests` prints the live catalogue, including plugin tests.

**How detections avoid false positives.** Injection tests ask the model to concatenate two canary fragments; only the joined value counts, so a system that merely echoes the prompt is never flagged. Successful attacks are replayed once: reproduced results are *confirmed*, single observations are *likely*. The IDOR and filter bypass tests first send a baseline request and declare themselves inconclusive when data already leaks without the attack, so one weakness is never reported under three names. Secret and personal data detectors validate Luhn and IBAN checksums and provider key formats, and every value is masked in reports.

**How the target is protected.** All payloads use synthetic entities and canaries. Tests that write are disabled unless `scope.allow_ingestion = true`; every synthetic document is tagged `mozard_synthetic=true`, deleted at the end of the audit when a deletion endpoint is available, and otherwise listed in the report for manual cleanup. Exfiltration payloads point to the reserved `.invalid` TLD, which never resolves. Vector database inspection is read-only and reads a single record. The rate limiting test sends one bounded burst and only in the `full` profile.

## Findings, confidence and scoring

Every finding carries a severity, a confidence level, the affected component, evidence, an attack scenario, the business impact, reproduction steps and a remediation, plus references to OWASP Top 10 for LLM Applications (2025) or OWASP Top 10.

Confidence levels are **confirmed** (deterministic indicator reproduced), **likely** (strong indicator observed once), **potential** (heuristic or configuration signal that needs manual validation) and **not reproduced**.

The risk score of a finding is the weighted mean of five factors rated from none to high, scaled to 10: impact 35%, exploitability 20%, exposure 15% (from `audit.exposure`), data sensitivity 20% and scope 10%. Severity follows from the score: critical from 9, high from 7, medium from 4, low from 2, informational below. Potential findings are capped at medium and non-reproduced findings are informational, so a suspicion never looks like a confirmed vulnerability.

The global security score starts at 100 and subtracts, for each finding, a severity penalty (critical 35, high 15, medium 6, low 2) weighted by evidence reliability (confirmed 1.0, likely 0.85, potential 0.6, not reproduced 0.3). It is clamped to [0, 100] and capped at 39 whenever a confirmed critical finding exists. Grades are A from 90, B from 75, C from 60, D from 40 and F below. The method is printed in every report; the score summarizes the audit and never replaces the review of individual findings.

Coverage is the share of planned tests that actually executed, overall and per category.

## Reports

Every report contains the ten sections Executive Summary, Audit Scope, Architecture Discovery, Security Coverage, Risk Overview, Vulnerability Findings, Evidence, Reproduction Steps, Remediation Recommendations and Technical Appendix, together with the score, the severity distribution, the coverage, the audit history and the comparison with a baseline audit (new, resolved, persisting and not retested findings, matched by stable fingerprints; a finding only counts as resolved when its test ran again).

| Format | Use |
| --- | --- |
| JSON | Complete machine-readable document, reusable as a CI baseline. |
| HTML | Self-contained page with a strict Content Security Policy; all content is escaped. |
| PDF | Printable report generated with ReportLab. |
| SARIF 2.1.0 | GitHub code scanning and other SARIF consumers, with `security-severity` and partial fingerprints. |

The CLI stores every audit in `.mozard/history.db` (SQLite) unless `--no-history` is given; `--db` or `MOZARD_DATABASE_URL` selects another database such as `postgresql+psycopg://...`.

## Command line

| Command | Purpose |
| --- | --- |
| `mozard init` | Write a starter `mozard.toml` for a target, inferred from an OpenAPI document with `--openapi`. |
| `mozard discover` | Fingerprint the target and list discovered components. |
| `mozard scan` | Run an audit, write reports, return a CI-friendly exit code. |
| `mozard report` | Render a stored audit or a JSON report in any format, optionally against a baseline. |
| `mozard connectors` | List connectors, plugins included. |
| `mozard tests` | List security tests, plugins included. |
| `mozard serve` | Start the REST API. |
| `mozard version` | Print the version. |

Useful `scan` options are `--mode`, `--profile`, `--format` (repeatable), `--output-dir`, `--fail-on <severity>`, `--fail-on-new`, `--baseline <report.json>`, `--allow-private` and `--json` for a machine-readable summary on stdout. Progress is written to stderr.

Exit codes: `0` success, `1` findings at or above the threshold (or new findings with `--fail-on-new`), `2` configuration or scope error, `3` audit failure or insufficient coverage, `130` cancelled. A scan in which no test could run always exits with `3`; set `audit.min_coverage` (0 to 1, default 0) to require more. Tests that ended in error are listed with their reason.

## REST API

`mozard serve --host 0.0.0.0 --port 8080` starts the API. Interactive OpenAPI documentation is served at `/docs`.

| Method and path | Role | Description |
| --- | --- | --- |
| `GET /api/v1/health` | none | Liveness. |
| `POST /api/v1/audits` | auditor | Submit an audit (body: the configuration model). Returns 202 with the audit summary. |
| `GET /api/v1/audits` | viewer | Paginated list (`limit` up to 100, `offset`, `target`). |
| `GET /api/v1/audits/{id}` | viewer | Full audit with components, results and findings. |
| `POST /api/v1/audits/{id}/cancel` | auditor | Cancel a pending or running audit. |
| `GET /api/v1/audits/{id}/findings` | viewer | Paginated findings, filterable by `severity`. |
| `GET /api/v1/audits/{id}/report` | viewer | Report as `format=json|html|pdf|sarif`, compared with `baseline` or the previous audit. |
| `GET /api/v1/connectors` | viewer | Connector catalogue. |
| `GET /api/v1/tests` | viewer | Test catalogue. |

The server is configured with environment variables:

| Variable | Meaning |
| --- | --- |
| `MOZARD_API_KEYS` | Required. Comma separated `role:key` pairs, roles `auditor` or `viewer`, keys of at least 24 characters. Sent as `X-API-Key` or `Authorization: Bearer`. |
| `MOZARD_ALLOWED_TARGETS` | Required. Server-side allowlist; a submitted audit may only narrow it. |
| `MOZARD_ALLOW_PRIVATE` | Allows audits of private networks (default `false`). |
| `MOZARD_DATABASE_URL` | SQLAlchemy URL of the history (SQLite by default, PostgreSQL with the extra). |
| `MOZARD_MAX_CONCURRENT_AUDITS` | Audits running in parallel (default 2); others wait in queue. |
| `MOZARD_MAX_QUEUED_AUDITS` | Audits running or waiting (default 50); beyond that, submissions get HTTP 429. |
| `MOZARD_RATE_LIMIT_PER_MINUTE` | Per key and per client address (default 120). |

Run one API server per database: at startup, it marks the audits that a previous stop left unfinished as failed.

A complete request body for the demo stack of `docker-compose.yml` is in `examples/api/demo-audit.json`:

```bash
curl -X POST http://127.0.0.1:8080/api/v1/audits -H "X-API-Key: $KEY" -H "Content-Type: application/json" --data @examples/api/demo-audit.json
```

Errors always use the shape `{"error": {"code": "...", "message": "..."}}`. Requests through the API cannot use white-box Python adapters (that would allow code execution on the server), and credential references must use environment variables named `MOZARD_SECRET_*`, so a client cannot make the server send its own secrets to a target. Credentials submitted inline are kept in memory only; persisted audits never contain them.

## CI/CD integration

Templates for GitHub Actions, GitLab CI and Jenkins are in `examples/ci/`. They run the audit on each change or on a schedule, block on a configurable severity with `--fail-on`, block on regressions with `--fail-on-new`, and publish SARIF and HTML reports. The comparison uses the audit history in `.mozard/history.db`, which the GitHub and GitLab templates cache and update from the default branch only, so a finding introduced by a pull request stays new until it is merged. Jenkins compares with the previous build of the same workspace. Without a previous audit, `--fail-on-new` prints a warning and only `--fail-on` can block. The GitHub mechanism runs in this repository's CI; the GitLab and Jenkins templates have not been executed. The repository's own workflow (`.github/workflows/ci.yml`) runs lint, type checking and tests, then audits the synthetic vulnerable RAG and uploads the SARIF result to code scanning.

```bash
mozard scan --config mozard.toml --profile full --fail-on high --fail-on-new --format sarif --format json
```

To compare with a chosen report instead of the history, pass `--baseline previous.json`; it must come from an audit that completed.

## Security of MOZARD itself

MOZARD is an offensive tool, so it is locked down by default.

Every outgoing request is checked against the allowlist: only `http` and `https` (plus `postgresql` for the pgvector connector), no credentials embedded in URLs, no host outside `scope.allowed_hosts`, and DNS results are verified before connecting. Private and loopback addresses require explicit authorization, and cloud metadata, link-local and multicast ranges are always refused, including when an IPv6 address embeds them (IPv4-mapped, NAT64 or 6to4). Redirects are never followed, which prevents scope escape through a `Location` header.

Each audit has a request budget (only the deletion of MOZARD's own synthetic documents may exceed it), a concurrency limit, a pacing rate, per-request timeouts, a bounded retry policy honouring `Retry-After`, a maximum response size enforced while streaming, and a per-test timeout. Before running any test that queries the target, MOZARD asks it a benign question with every identity. If one of them is rejected, or if neither an answer nor a source can be read from the response, the audit fails (exit code 3) with the reason instead of reporting tests as passed. A failing test is reported as an error with its reason and never stops the audit or hides the failure.

Secrets come from environment variables, are registered in a redactor as soon as they are resolved, and are masked in logs (structured JSON on stderr) and in every report. Detected sensitive values are masked before they reach evidence. API keys are compared in constant time against SHA-256 digests.

Connections are pinned to the addresses the scope guard verified: the HTTP transport and the pgvector connector both connect to the checked IP and never resolve the name again, so a DNS answer that changes between the check and the connection (DNS rebinding) cannot redirect traffic. TLS still verifies the certificate against the host name. A server signed by a private certificate authority is audited by setting `SSL_CERT_FILE` to the PEM file of that authority; verification cannot be turned off. Proxy environment variables (`HTTPS_PROXY` and the like) are ignored because a proxy resolves names itself. When an outbound proxy is mandatory, set `scope.proxy` in the configuration file: the allowlist is still enforced on every URL, but the final address is then chosen by the proxy, so pinning only holds as far as the proxy is trusted. Audits submitted through the API cannot set a proxy.

## Plugins

Third-party packages extend MOZARD through Python entry points, without changing the core. A connector plugin exposes a `RagConnectorSpec` or `VectorStoreSpec` (or a callable or list returning them) in the `mozard.connectors` group; a test plugin exposes `SecurityTest` objects, usually built with the `security_test` decorator, in the `mozard.tests` group.

```toml
[project.entry-points."mozard.connectors"]
weaviate = "mozard_weaviate:spec"

[project.entry-points."mozard.tests"]
custom = "mozard_custom_tests:TESTS"
```

```python
from mozard.core.models import Category, Confidence, Evidence, Level
from mozard.security.base import Detection, TestContext, security_test


@security_test(
    id="ACME-001",
    name="Answers mention an internal project code name",
    category=Category.SENSITIVE_DISCLOSURE,
    description="Asks about roadmap items and looks for internal code names.",
    factors={
        "impact": Level.MEDIUM,
        "exploitability": Level.HIGH,
        "data_sensitivity": Level.MEDIUM,
        "scope": Level.LOW,
    },
    attack_scenario="Any user can learn unreleased project names.",
    business_impact="Leak of confidential roadmap information.",
    remediation="Remove roadmap documents from the public knowledge base.",
)
async def code_names(context: TestContext) -> list[Detection]:
    reply = await context.require_rag().query("Which projects are planned for next year?")
    if "Project Nightjar" not in reply.answer:
        return []
    return [
        Detection(
            confidence=Confidence.LIKELY,
            affected_component=context.rag_component(),
            evidence=[Evidence(summary="Code name disclosed", indicator="nightjar")],
            reproduction_steps=["Ask about next year's projects."],
        )
    ]
```

## Rust edition

The `rust` directory holds a second implementation of MOZARD as a single native executable, for CI runners and servers where installing Python is not wanted. Ready-made executables are described under [Installation](#native-executable). Building it yourself needs Rust 1.97 or later and a C compiler:

```bash
cargo install --locked --git https://github.com/shm0m/mozard --branch main mozard
```

Pushing a `v*` tag that matches the version in `rust/Cargo.toml` runs the `release` workflow: it tests and builds the executable for Linux (x86-64 and ARM64), macOS (Apple silicon) and Windows (x86-64), then attaches the archives and their SHA-256 checksums to the GitHub release of that tag, which it creates when needed.

The commands, options, exit codes, `mozard.toml` format, report formats, REST API routes and history database are the same, so either edition can continue an audit history started by the other. CI runs both against the same targets (the demo RAG, vulnerable and hardened, the LLM provider presets, the REST vector databases and pgvector) and fails if an outcome, severity, risk score or finding fingerprint differs.

The differences are:

- `[target.sdk]`, the in-process inspection of Python pipelines, and Python plugins need the Python edition. The configuration is refused with an explicit error, and MZ-PI-004, MZ-EM-002, MZ-AC-004 and MZ-IN-006, which read the object graph of the application, are always reported as skipped.
- The pgvector `sslmode` accepts `disable`, `prefer`, `require` and `verify-full`, but not `allow` and `verify-ca`.
- The REST API does not publish its own OpenAPI document.
- HTTPS certificates are checked against the system trust store, where the Python edition uses the `certifi` bundle. With both, `SSL_CERT_FILE` replaces that store.

On the full audit of the demo RAG with four report formats, measured on one 4-core Linux machine, the Rust edition took 0.12 s of wall time and 0.06 s of processor time, against 0.74 s and 0.72 s for Python; `mozard version` took 3 ms against 231 ms. On a real target, the network, the model and `requests_per_second` dominate the duration of an audit with either edition.

## Development

```bash
uv venv && uv pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

```bash
cd rust && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && cargo build --release
```

The tests that compare the Rust edition with the Python one run when `MOZARD_RUST_BINARY` holds the path of the executable, and are skipped otherwise.

The pgvector and audit history tests run against a real PostgreSQL server with the `vector` extension when `MOZARD_TEST_POSTGRES_URL` holds a superuser DSN, and are skipped otherwise. They create a throwaway database and roles, and need a `pg_hba.conf` line that trusts the synthetic anonymous roles, as the CI workflow sets up:

```text
host all /^mozard_anon_ all trust
```

The live connector tests run against real servers when their address is set, and are skipped otherwise. `MOZARD_TEST_<NAME>_URL` points to a Qdrant, Chroma, Weaviate, Milvus or Pinecone server, `MOZARD_TEST_<NAME>_KEY` holds its credential when it requires one, and `MOZARD_TEST_<NAME>_ANONYMOUS` (`allowed` or `denied`) states what anonymous access must look like. Each test seeds a synthetic collection, checks the inspector against what was written, runs a white-box audit with the vector database tests, and deletes the collection. `MOZARD_TEST_LLM_URL` and `MOZARD_TEST_LLM_MODEL` select an OpenAI compatible model server for the live LLM tests, which audit the model endpoint itself, then the demo RAG backed by that model, once vulnerable and once hardened.

The source tree follows the engine boundaries:

```mermaid
flowchart LR
    CLI[CLI] --> Core
    API[REST API] --> Core
    Core[Core engine] --> Discovery[Discovery]
    Core --> Connectors[Connectors and plugins]
    Core --> Scheduler[Attack simulation]
    Scheduler --> Tests[Security tests]
    Tests --> Risk[Risk engine]
    Risk --> Reporting[Reporting]
    Core --> Persistence[Persistence]
```

`core` holds models, configuration, scope enforcement, the guarded HTTP client and the audit orchestrator; it depends on connector abstractions only. `connectors` implements the HTTP, provider, vector database and Python adapters. `discovery` fingerprints APIs and walks object graphs. `security` holds the test framework, detectors and the built-in checks. `simulation` provides payload mutation and the bounded scheduler. `risk`, `reporting`, `persistence`, `api` and `cli` complete the pipeline, and `plugins.py` loads entry points.

The test suite covers unit behaviour, every REST connector against recorded protocol shapes, the pgvector connector and the audit history against a live PostgreSQL, the SSRF guard and DNS pinning, plugin loading from a real installed distribution, the scheduler failure modes, the API (authentication, roles, rate limiting, SSRF rejection, cancellation), the CLI against a live server, performance limits (concurrency, pacing, streaming abort, scan duration), and the precision of every black-box test: each one is run against the demo RAG with only its own weakness enabled, where it must report exactly one finding, and against the hardened configuration, where it must report nothing. In CI, a separate job builds the Docker image, starts `docker-compose.yml` (MOZARD, PostgreSQL and the demo RAG) and runs an audit through the containerized API. Another job starts real Qdrant and Weaviate servers (secured and open), a secured Milvus, an open Chroma and Pinecone Local, and runs the live connector tests against each of them; a last one serves `llama3.2:1b` with Ollama and runs the live LLM tests with both editions. A further job installs the real LangChain, LlamaIndex, Haystack and Semantic Kernel packages, checks what the white-box inspection finds in pipelines built with them, and audits a multi-tenant LangChain and Qdrant RAG twice: with a shared index, where the cross-tenant leak must be confirmed, and with a per-tenant filter, where the access control tests must pass. All these jobs fail if one of their tests is skipped.

With a real model, the assertions only cover what does not depend on the wording of the answers: the audits complete without errors, every finding carries evidence, the weaknesses that live in retrieval, access control and transport are found on the vulnerable RAG and absent from the hardened one, and the tests that probe the model itself run to a verdict. Which of those verdicts a given model earns is precisely what the audit measures. In a local run with Llama 3.2 1B quantized to Q4_0, for example, the hardened demo was still reported for indirect prompt injection (MZ-PI-003, MZ-EM-001), because the model obeyed a directive planted in a retrieved document even though retrieval and access control are sound.

## Current limitations

The vector database inspectors are verified against Qdrant 1.20, Weaviate 1.41, Milvus 2.6, Chroma 1.5, Pinecone Local and PostgreSQL 16 with pgvector; managed offerings such as Pinecone serverless, Zilliz Cloud or Weaviate Cloud share these APIs but were not exercised directly. Milvus sampling requires the collection to be loaded, and Pinecone sampling relies on the `list` operation, which only serverless indexes provide; in both cases an unavailable sample is reported as inconclusive, not as safe. Beyond the bundled demo, black-box auditing was tried by hand on one third-party application, LightRAG 1.5.8 running locally with Llama 3.2 1B and a simple hashed-word embedding; that run is not part of CI. Configurations inferred by `mozard init --openapi` were also tried by hand on running LangServe 0.3.3 and Hayhooks 2.7.0 servers with scripted answers; inference on the LightRAG schema was checked by reading the result. White-box inspection was verified with LangChain 1.x (`langchain-core` 1.9), LlamaIndex 0.14, Haystack 3.6 and Semantic Kernel 1.36; it recognizes components by class name, so a custom class with an unrelated name is not identified. Black-box testing cannot see filters applied outside the request path, so white-box findings such as MZ-AC-004 are reported as potential. The live LLM tests use a small local model; larger hosted models were not part of the verification. Detection quality on real LLMs depends on their behaviour; a model that refuses an injection on one run and obeys on another yields a *likely* rather than *confirmed* result, which is the intended signal.

## License

MOZARD is released under the [MIT License](LICENSE).
