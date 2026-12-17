from __future__ import annotations

import asyncio
import os
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from importlib.util import find_spec
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import unquote, urlsplit

from pydantic import Field

from mozard.connectors.base import CollectionListing, CollectionSample, VectorStoreInspector
from mozard.connectors.providers import parse_options
from mozard.connectors.vector_stores import MAX_DESCRIBED_COLLECTIONS, exposes_text, store_component
from mozard.core.config import StrictModel, VectorStoreConfig
from mozard.core.errors import ConfigurationError, ConnectorError
from mozard.core.http import GuardedHttpClient
from mozard.core.logging import redactor
from mozard.core.models import Component
from mozard.core.scope import POSTGRES_SCHEMES

if TYPE_CHECKING:
    import psycopg

VECTOR_TYPES = ["vector", "halfvec", "sparsevec"]
AUTH_SQLSTATES = frozenset({"28000", "28P01"})
CLIENT_AUTH_FAILURES = ("authentication method requirement", "no password supplied")
DENIED_SQLSTATE = "42501"
DECLARED_DIMENSION = re.compile(r"\((\d+)\)")

TABLES_QUERY = """
SELECT c.oid, n.nspname, c.relname, a.attname, t.typname, format_type(a.atttypid, a.atttypmod)
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
JOIN pg_type t ON t.oid = a.atttypid
WHERE c.relkind IN ('r', 'p', 'm', 'v')
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND EXISTS (
    SELECT 1 FROM pg_attribute v JOIN pg_type vt ON vt.oid = v.atttypid
    WHERE v.attrelid = c.oid AND v.attnum > 0 AND NOT v.attisdropped AND vt.typname = ANY(%s)
  )
ORDER BY n.nspname, c.relname, a.attnum
"""

TABLE_SECURITY_QUERY = """
SELECT c.oid, c.relrowsecurity, coalesce(string_agg(DISTINCT am.amname, ',' ORDER BY am.amname), '')
FROM pg_class c
LEFT JOIN pg_index i ON i.indrelid = c.oid
LEFT JOIN pg_class ic ON ic.oid = i.indexrelid
LEFT JOIN pg_am am ON am.oid = ic.relam
WHERE c.oid = ANY(%s)
GROUP BY c.oid, c.relrowsecurity
"""


class PgVectorOptions(StrictModel):
    user: str = Field(min_length=1, max_length=63, pattern=r"^[A-Za-z_][\w$-]*$")
    sslmode: Literal["disable", "allow", "prefer", "require", "verify-ca", "verify-full"] = "prefer"


@dataclass(frozen=True)
class PgColumn:
    name: str
    type_name: str
    declared_type: str

    @property
    def is_vector(self) -> bool:
        return self.type_name in VECTOR_TYPES


@dataclass(frozen=True)
class PgTable:
    oid: int
    schema: str
    name: str
    columns: tuple[PgColumn, ...]

    @property
    def qualified_name(self) -> str:
        return f"{self.schema}.{self.name}"


class AccessDenied(ConnectorError):
    def __init__(self, status: int) -> None:
        super().__init__(f"pgvector access denied (status {status})")
        self.status = status


def _dimension(column: PgColumn, value: Any) -> int | None:
    declared = DECLARED_DIMENSION.search(column.declared_type)
    if declared:
        return int(declared.group(1))
    text = str(value)
    if column.type_name == "sparsevec":
        total = text.rpartition("/")[2]
        return int(total) if total.isdigit() else None
    return len(text.strip("[]").split(",")) if text.strip("[]") else None


def _flatten(values: list[Any]) -> list[Any]:
    return [item for value in values for item in (value.values() if isinstance(value, dict) else [value])]


class PgVectorInspector(VectorStoreInspector):
    kind = "pgvector"

    def __init__(self, config: VectorStoreConfig, http: GuardedHttpClient) -> None:
        if find_spec("psycopg") is None:
            raise ConfigurationError("the pgvector connector requires the postgres extra: mozard[postgres]")
        if config.auth.type not in {"none", "password"}:
            raise ConfigurationError("the pgvector connector supports auth type none or password")
        self.config = config
        self.guard = http.guard
        self.timeout = http.limits.timeout_seconds
        self.url = config.url.rstrip("/")
        self.host, self.port = self.guard.check_url_syntax(self.url, POSTGRES_SCHEMES)
        parts = urlsplit(self.url)
        if parts.query or parts.fragment:
            raise ConfigurationError("pgvector URLs must not carry query parameters; use options instead")
        self.database = unquote(parts.path.lstrip("/")) or "postgres"
        self.options = parse_options(PgVectorOptions, config.options, "pgvector")
        self.authenticated = config.auth.type == "password"
        self._tables: dict[str, PgTable] = {}

    async def _connect(self, authenticated: bool) -> psycopg.AsyncConnection[tuple[Any, ...]]:
        import psycopg
        from psycopg.conninfo import make_conninfo

        addresses = await self.guard.check(self.url, POSTGRES_SCHEMES)
        password = self.config.auth.secret() if authenticated else None
        credentials = {
            "passfile": os.devnull,
            **({"password": password} if password else {"require_auth": "none"}),
        }
        conninfo = make_conninfo(
            host=self.host,
            hostaddr=str(addresses[0]),
            port=self.port,
            dbname=self.database,
            user=self.options.user,
            sslmode=self.options.sslmode,
            connect_timeout=max(1, int(self.timeout)),
            application_name="mozard",
            options=f"-c default_transaction_read_only=on -c statement_timeout={int(self.timeout * 1000)}",
            **credentials,
        )
        try:
            return await asyncio.wait_for(
                psycopg.AsyncConnection.connect(conninfo, autocommit=True), self.timeout
            )
        except psycopg.OperationalError as error:
            message = str(error)
            if error.sqlstate in AUTH_SQLSTATES or any(marker in message for marker in CLIENT_AUTH_FAILURES):
                raise AccessDenied(401) from None
            raise ConnectorError(f"pgvector connection failed: {redactor.redact(message)}") from None
        except TimeoutError:
            raise ConnectorError(f"pgvector connection to {self.host}:{self.port} timed out") from None

    @asynccontextmanager
    async def _session(self, authenticated: bool) -> AsyncIterator[psycopg.AsyncConnection[tuple[Any, ...]]]:
        import psycopg

        connection = await self._connect(authenticated)
        try:
            yield connection
        except psycopg.Error as error:
            if error.sqlstate == DENIED_SQLSTATE:
                raise AccessDenied(403) from None
            raise ConnectorError(f"pgvector query failed: {redactor.redact(str(error))}") from None
        finally:
            await connection.close()

    async def _load_tables(self, connection: psycopg.AsyncConnection[tuple[Any, ...]]) -> list[PgTable]:
        cursor = await connection.execute(TABLES_QUERY, (VECTOR_TYPES,))
        grouped: dict[int, tuple[str, str, list[PgColumn]]] = {}
        for oid, schema, table, column, type_name, declared in await cursor.fetchall():
            grouped.setdefault(oid, (schema, table, []))[2].append(PgColumn(column, type_name, declared))
        tables = [
            PgTable(oid, schema, name, tuple(columns)) for oid, (schema, name, columns) in grouped.items()
        ]
        self._tables.update({table.qualified_name: table for table in tables})
        return tables

    async def list_collections(self, authenticated: bool = True) -> CollectionListing:
        try:
            async with self._session(authenticated) as connection:
                tables = await self._load_tables(connection)
        except AccessDenied as denied:
            return CollectionListing(denied.status, ())
        return CollectionListing(200, tuple(table.qualified_name for table in tables))

    async def sample(
        self, collection: str, with_vectors: bool, authenticated: bool = True
    ) -> CollectionSample:
        from psycopg import sql

        try:
            async with self._session(authenticated) as connection:
                if collection not in self._tables:
                    await self._load_tables(connection)
                table = self._tables.get(collection)
                if table is None:
                    raise ConnectorError(f"pgvector table {collection!r} not found")
                columns = [column for column in table.columns if with_vectors or not column.is_vector]
                query = sql.SQL("SELECT {} FROM {} LIMIT 1").format(
                    sql.SQL(", ").join(sql.Identifier(column.name) for column in columns),
                    sql.Identifier(table.schema, table.name),
                )
                cursor = await connection.execute(query)
                row = await cursor.fetchone()
        except AccessDenied as denied:
            return CollectionSample(collection, denied.status, (), False, None)
        if row is None:
            return CollectionSample(collection, 200, (), False, None)
        values = dict(zip((column.name for column in columns), row, strict=True))
        scalars = [column for column in columns if not column.is_vector]
        vectors = [column for column in columns if column.is_vector and values[column.name] is not None]
        return CollectionSample(
            collection,
            200,
            tuple(sorted(column.name for column in scalars)),
            exposes_text(_flatten([values[column.name] for column in scalars])),
            _dimension(vectors[0], values[vectors[0].name]) if vectors else None,
        )

    async def components(self) -> list[Component]:
        async with self._session(True) as connection:
            version = await (await connection.execute("SHOW server_version")).fetchone()
            extension = await (
                await connection.execute("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
            ).fetchone()
            superuser = await (
                await connection.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            ).fetchone()
            tables = await self._load_tables(connection)
            described = tables[:MAX_DESCRIBED_COLLECTIONS]
            cursor = await connection.execute(TABLE_SECURITY_QUERY, ([table.oid for table in described],))
            security = {oid: (rls, methods) for oid, rls, methods in await cursor.fetchall()}
            tls = connection.info.pgconn.ssl_in_use
        details = {
            "version": str(version[0]) if version else "unknown",
            "url": self.url,
            "extension": str(extension[0]) if extension else "missing",
            "tls": str(tls).lower(),
            "role": self.options.user,
            "role.superuser": str(bool(superuser and superuser[0])).lower(),
            "collections": str(len(tables)),
        }
        for table in described:
            rls, methods = security.get(table.oid, (False, ""))
            vectors = " ".join(
                f"{column.name}:{column.declared_type}" for column in table.columns if column.is_vector
            )
            details[f"collection.{table.qualified_name}"] = (
                f"{vectors} rls={str(rls).lower()} indexes={methods or 'none'}"
            )
        return store_component(self.kind, details)

    async def plaintext_transport(self) -> bool:
        async with self._session(True) as connection:
            return not connection.info.pgconn.ssl_in_use
