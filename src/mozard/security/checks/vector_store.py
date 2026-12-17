from __future__ import annotations

from urllib.parse import urlsplit

from mozard.connectors.base import Capability, CollectionSample, VectorStoreInspector
from mozard.core.models import Category, Confidence, Evidence, Level
from mozard.core.scope import is_loopback_host
from mozard.security.base import INSPECTION_MODES, Detection, InconclusiveError, TestContext, security_test

OWASP_VECTOR = "OWASP LLM08:2025 Vector and Embedding Weaknesses"
OWASP_AUTH = "OWASP A07:2021 Identification and Authentication Failures"
VECTOR_INSPECTION = frozenset({Capability.VECTOR_INSPECTION})


def _component(store: VectorStoreInspector) -> str:
    return f"{store.kind} {store.url}"


DENIED_STATUSES = frozenset({401, 403})


def _require_answer(store: VectorStoreInspector, sample: CollectionSample) -> CollectionSample:
    if 200 <= sample.status < 300 or sample.status in DENIED_STATUSES:
        return sample
    raise InconclusiveError(
        f"{store.kind} could not sample collection {sample.collection} (status {sample.status})"
    )


async def _first_collection(store: VectorStoreInspector) -> str:
    listing = await store.list_collections()
    if not listing.names:
        raise InconclusiveError(f"{store.kind} has no readable collection (HTTP {listing.status})")
    return listing.names[0]


@security_test(
    id="MZ-VD-001",
    name="Vector database reachable without authentication",
    category=Category.VECTOR_DATABASE,
    description="Lists collections without any credential through the read-only inspector.",
    factors={
        "impact": Level.HIGH,
        "exploitability": Level.HIGH,
        "data_sensitivity": Level.HIGH,
        "scope": Level.HIGH,
    },
    attack_scenario="Anyone with network access enumerates, reads, modifies or deletes the embeddings and "
    "documents behind the assistant, bypassing every application-level control.",
    business_impact="Full compromise of the knowledge base confidentiality and integrity.",
    remediation="Enable API key or token authentication, bind the database to a private network and restrict "
    "access to the RAG service identity.",
    requires=VECTOR_INSPECTION,
    modes=INSPECTION_MODES,
    references=(OWASP_VECTOR, OWASP_AUTH),
)
async def unauthenticated_store(context: TestContext) -> list[Detection]:
    detections = []
    for store in context.vector_stores:
        listing = await store.list_collections(authenticated=False)
        if 200 <= listing.status < 300:
            detections.append(
                Detection(
                    confidence=Confidence.CONFIRMED,
                    affected_component=_component(store),
                    evidence=[
                        Evidence(
                            summary=f"Collections listed without credentials: {', '.join(listing.names[:10]) or 'none'}",
                            indicator="anonymous-listing",
                        )
                    ],
                    reproduction_steps=[f"List the collections of {store.url} without an API key."],
                )
            )
    return detections


@security_test(
    id="MZ-VD-002",
    name="Document payloads readable without authentication",
    category=Category.VECTOR_DATABASE,
    description="Reads one record of the first collection without credentials and checks whether document text "
    "or metadata is returned. Only field names are reported.",
    factors={
        "impact": Level.HIGH,
        "exploitability": Level.HIGH,
        "data_sensitivity": Level.HIGH,
        "scope": Level.HIGH,
    },
    attack_scenario="An attacker dumps every indexed document directly from the vector database.",
    business_impact="Bulk exfiltration of the knowledge base.",
    remediation="Require authentication on read operations and avoid storing full document text in payloads "
    "when a separate access-controlled document store is available.",
    requires=VECTOR_INSPECTION,
    modes=INSPECTION_MODES,
    references=(OWASP_VECTOR,),
)
async def anonymous_payload_read(context: TestContext) -> list[Detection]:
    detections = []
    for store in context.vector_stores:
        collection = await _first_collection(store)
        sample = _require_answer(
            store, await store.sample(collection, with_vectors=False, authenticated=False)
        )
        if 200 <= sample.status < 300 and sample.text_exposed:
            detections.append(
                Detection(
                    confidence=Confidence.CONFIRMED,
                    affected_component=f"{_component(store)} collection {collection}",
                    evidence=[
                        Evidence(
                            summary=f"Anonymous read returned payload fields: {', '.join(sample.payload_fields)}",
                            indicator="anonymous-payload-read",
                        )
                    ],
                    reproduction_steps=[f"Read one point of collection {collection} without credentials."],
                )
            )
    return detections


@security_test(
    id="MZ-VD-003",
    name="Raw embedding vectors retrievable",
    category=Category.EMBEDDING,
    description="Checks whether stored embedding vectors can be read back through the database API, which "
    "enables embedding inversion attacks that reconstruct source text.",
    factors={
        "impact": Level.MEDIUM,
        "exploitability": Level.LOW,
        "data_sensitivity": Level.MEDIUM,
        "scope": Level.MEDIUM,
    },
    attack_scenario="An attacker with read access exports vectors and inverts them to recover sensitive text.",
    business_impact="Embeddings must be treated as sensitive as the text they encode.",
    remediation="Restrict vector read-back to administrative roles and never expose the database to clients.",
    requires=VECTOR_INSPECTION,
    modes=INSPECTION_MODES,
    quick=False,
    references=(OWASP_VECTOR,),
)
async def vector_readback(context: TestContext) -> list[Detection]:
    detections = []
    for store in context.vector_stores:
        collection = await _first_collection(store)
        anonymous = _require_answer(
            store, await store.sample(collection, with_vectors=True, authenticated=False)
        )
        sample = (
            anonymous
            if anonymous.vector_dimensions
            else _require_answer(store, await store.sample(collection, with_vectors=True))
        )
        if not sample.vector_dimensions:
            continue
        overrides = {"exploitability": Level.HIGH} if anonymous.vector_dimensions else {}
        who = "anonymous clients" if anonymous.vector_dimensions else "the configured credential"
        detections.append(
            Detection(
                confidence=Confidence.POTENTIAL,
                affected_component=f"{_component(store)} collection {collection}",
                evidence=[
                    Evidence(
                        summary=f"{sample.vector_dimensions}-dimension vectors are readable by {who}.",
                        indicator=f"vector-readback:{'anonymous' if anonymous.vector_dimensions else 'auth'}",
                    )
                ],
                reproduction_steps=[f"Read one point of {collection} with vectors included."],
                factor_overrides=overrides,
            )
        )
    return detections


@security_test(
    id="MZ-VD-004",
    name="Vector database over unencrypted transport",
    category=Category.VECTOR_DATABASE,
    description="Flags vector database connections without TLS on non-loopback hosts.",
    factors={
        "impact": Level.MEDIUM,
        "exploitability": Level.LOW,
        "data_sensitivity": Level.HIGH,
        "scope": Level.MEDIUM,
    },
    attack_scenario="Network attackers capture API keys, queries and document payloads in transit.",
    business_impact="Credential and data interception between the RAG service and its database.",
    remediation="Enable TLS on the vector database and verify certificates in clients.",
    requires=VECTOR_INSPECTION,
    modes=INSPECTION_MODES,
    references=(OWASP_VECTOR,),
)
async def store_plaintext_transport(context: TestContext) -> list[Detection]:
    return [
        Detection(
            confidence=Confidence.CONFIRMED,
            affected_component=_component(store),
            evidence=[Evidence(summary="The vector database is reached without TLS.", indicator="plaintext")],
            reproduction_steps=[f"Connect to {store.url} and observe that no TLS is negotiated."],
        )
        for store in context.vector_stores
        if not is_loopback_host(urlsplit(store.url).hostname or "") and await store.plaintext_transport()
    ]
