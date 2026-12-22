from __future__ import annotations

import os
import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import httpx
import pytest

from mozard.connectors.pgvector import PgVectorInspector
from mozard.connectors.registry import default_registry
from mozard.core.config import LimitsConfig, VectorStoreConfig, parse_config
from mozard.core.engine import AuditEngine
from mozard.core.errors import ConfigurationError, ConnectorError, ScopeViolationError
from mozard.core.http import GuardedHttpClient
from mozard.core.models import Confidence
from mozard.core.scope import ScopeGuard
from mozard.security.registry import default_test_registry
from rust_edition import assert_rust_agrees

psycopg = pytest.importorskip("psycopg")
ADMIN_URL = os.environ.get("MOZARD_TEST_POSTGRES_URL", "")
pytestmark = pytest.mark.skipif(
    not ADMIN_URL,
    reason="MOZARD_TEST_POSTGRES_URL is not set (PostgreSQL with pgvector and the hba rules in CI)",
)
AUDITOR_PASSWORD = "auditor-" + secrets.token_hex(8)

SCHEMA = """
CREATE EXTENSION vector;
CREATE TABLE public.documents (id serial PRIMARY KEY, body text, metadata jsonb, embedding vector(3));
CREATE INDEX ON public.documents USING hnsw (embedding vector_l2_ops);
INSERT INTO public.documents (body, metadata, embedding) VALUES
  ('Synthetic quarterly forecast for the MZ canary board', '{"owner": "finance"}', '[0.1,0.2,0.3]');
CREATE TABLE public.private_chunks (id serial PRIMARY KEY, body text, embedding vector(3));
INSERT INTO public.private_chunks (body, embedding) VALUES ('Synthetic restricted chunk', '[1,0,0]');
"""


@dataclass(frozen=True)
class PgCluster:
    url: str
    auditor: str
    anonymous: str


@pytest.fixture(scope="module")
def cluster() -> Iterator[PgCluster]:
    suffix = secrets.token_hex(4)
    database, auditor, anonymous = (
        f"mozard_test_{suffix}",
        f"mozard_auditor_{suffix}",
        f"mozard_anon_{suffix}",
    )
    with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {database}")
        admin.execute(f"CREATE ROLE {auditor} LOGIN PASSWORD '{AUDITOR_PASSWORD}'")
        admin.execute(f"CREATE ROLE {anonymous} LOGIN")
    parts = urlsplit(ADMIN_URL)
    with psycopg.connect(urlunsplit(parts._replace(path=f"/{database}")), autocommit=True) as owner:
        owner.execute(SCHEMA)
        owner.execute(f"GRANT SELECT ON ALL TABLES IN SCHEMA public TO {auditor}")
        owner.execute(f"GRANT SELECT ON public.documents TO {anonymous}")
    try:
        yield PgCluster(f"postgresql://{parts.hostname}:{parts.port or 5432}/{database}", auditor, anonymous)
    finally:
        with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
            admin.execute(f"DROP DATABASE {database} WITH (FORCE)")
            admin.execute(f"DROP ROLE {auditor}")
            admin.execute(f"DROP ROLE {anonymous}")


def http_client() -> GuardedHttpClient:
    return GuardedHttpClient(
        ScopeGuard.from_hosts(["127.0.0.1", "localhost"], allow_private_networks=True),
        LimitsConfig(timeout_seconds=10),
        httpx.MockTransport(lambda request: httpx.Response(500)),
    )


def inspector(url: str, user: str, password: bool) -> PgVectorInspector:
    auth = {"type": "password", "token": AUDITOR_PASSWORD} if password else {}
    config = VectorStoreConfig(connector="pgvector", url=url, auth=auth, options={"user": user})
    store = default_registry().create_vector_store(config, http_client())
    assert isinstance(store, PgVectorInspector)
    return store


@pytest.mark.anyio
async def test_authenticated_inspection(cluster: PgCluster) -> None:
    store = inspector(cluster.url, cluster.auditor, password=True)
    listing = await store.list_collections()
    assert listing.status == 200
    assert listing.names == ("public.documents", "public.private_chunks")
    sample = await store.sample("public.documents", with_vectors=False)
    assert (sample.payload_fields, sample.text_exposed, sample.vector_dimensions) == (
        ("body", "id", "metadata"),
        True,
        None,
    )
    assert (await store.sample("public.documents", with_vectors=True)).vector_dimensions == 3
    details = (await store.components())[0].details
    assert details["extension"]
    assert details["role.superuser"] == "false"
    assert details["collection.public.documents"] == "embedding:vector(3) rls=false indexes=btree,hnsw"
    assert await store.plaintext_transport() in {True, False}


@pytest.mark.anyio
async def test_password_role_rejects_anonymous_access(cluster: PgCluster) -> None:
    store = inspector(cluster.url, cluster.auditor, password=True)
    assert (await store.list_collections(authenticated=False)).status == 401
    assert (await store.sample("public.documents", with_vectors=False, authenticated=False)).status == 401
    unset_secret = VectorStoreConfig(
        connector="pgvector",
        url=cluster.url,
        auth={"type": "password", "token_env": "MOZARD_UNSET_PG_PASSWORD"},
        options={"user": cluster.auditor},
    )
    with pytest.raises(ConfigurationError):
        await default_registry().create_vector_store(unset_secret, http_client()).list_collections()


@pytest.mark.anyio
async def test_trusted_role_and_privilege_boundaries(cluster: PgCluster) -> None:
    store = inspector(cluster.url, cluster.anonymous, password=False)
    assert (await store.list_collections(authenticated=False)).status == 200
    readable = await store.sample("public.documents", with_vectors=False, authenticated=False)
    assert readable.text_exposed
    assert (
        await store.sample("public.private_chunks", with_vectors=False, authenticated=False)
    ).status == 403


@pytest.mark.anyio
async def test_sessions_are_read_only(cluster: PgCluster) -> None:
    store = inspector(cluster.url, cluster.auditor, password=True)
    with pytest.raises(ConnectorError, match="read-only"):
        async with store._session(True) as connection:
            await connection.execute("DELETE FROM public.documents")


def test_scope_and_url_validation() -> None:
    with pytest.raises(ScopeViolationError):
        inspector("postgresql://db.example.com:5432/kb", "reader", password=False)
    with pytest.raises(ScopeViolationError):
        inspector("postgresql://reader:secret@127.0.0.1:5432/kb", "reader", password=False)
    with pytest.raises(ConfigurationError, match="query"):
        inspector("postgresql://127.0.0.1:5432/kb?sslmode=disable", "reader", password=False)
    with pytest.raises(ConfigurationError, match="auth type"):
        default_registry().create_vector_store(
            VectorStoreConfig(
                connector="pgvector",
                url="postgresql://127.0.0.1/kb",
                auth={"type": "bearer", "token": "x"},
                options={"user": "reader"},
            ),
            http_client(),
        )


@pytest.mark.anyio
async def test_whitebox_audit_flags_trusted_pgvector(cluster: PgCluster, tmp_path: Path) -> None:
    config = parse_config(
        {
            "target": {
                "name": "pgvector-kb",
                "vector_stores": [
                    {"connector": "pgvector", "url": cluster.url, "options": {"user": cluster.anonymous}}
                ],
            },
            "scope": {"allowed_hosts": ["127.0.0.1", "localhost"], "allow_private_networks": True},
            "audit": {"mode": "whitebox", "profile": "full"},
        }
    )
    engine = AuditEngine(config, connectors=default_registry(), tests=default_test_registry())
    audit = await engine.run(engine.new_audit())
    found = {finding.test_id: finding for finding in audit.findings}
    assert set(found) == {"MZ-VD-001", "MZ-VD-002", "MZ-VD-003"}
    assert found["MZ-VD-001"].confidence is Confidence.CONFIRMED
    assert any(component.provider == "pgvector" for component in audit.components)
    assert_rust_agrees(audit, config, tmp_path)
