from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from mozard.core.errors import ConfigurationError

QUESTION_NAMES = (
    "question",
    "query",
    "prompt",
    "userquery",
    "userinput",
    "usermessage",
    "message",
    "input",
    "q",
    "text",
    "content",
)
ANSWER_NAMES = (
    "answer",
    "response",
    "output",
    "reply",
    "completion",
    "generatedtext",
    "generation",
    "result",
    "text",
    "content",
    "message",
)
SOURCE_NAMES = (
    "sources",
    "references",
    "citations",
    "sourcedocuments",
    "sourcenodes",
    "retrieveddocuments",
    "retrievedchunks",
    "contexts",
    "context",
    "documents",
    "docs",
    "chunks",
    "passages",
    "hits",
    "matches",
)
TEXT_NAMES = ("text", "content", "pagecontent", "chunk", "snippet", "passage", "body", "excerpt", "document")
METADATA_NAMES = ("metadata", "meta")
IDENTITY_NAMES = frozenset({"user", "userid", "username", "tenant", "tenantid"})
DOCUMENT_ID_NAMES = ("id", "documentid", "docid")
DOCUMENT_LABEL_NAMES = frozenset({"name", "title", "filename", "filesource", "source"})
SOURCES_FLAG = re.compile(r"^(include|return|with|show).*(source|reference|context|citation|chunk|document)")
QUERY_PATH = re.compile(r"query|ask|chat|rag|answer|question|completion|invoke|generate", re.IGNORECASE)
OTHER_PURPOSE_PATH = re.compile(
    r"stream|batch|feedback|ingest|upload|insert|index|document|create|edit|update|delete|login|admin",
    re.IGNORECASE,
)
INGESTION_PATH = re.compile(r"ingest|document|insert|index|upload|knowledge|corpus", re.IGNORECASE)
MAX_REFERENCE_HOPS = 10
MAX_FIELD_DEPTH = 6
MAX_FIELDS = 2000


@dataclass(frozen=True)
class SchemaField:
    path: tuple[str, ...]
    schema: dict[str, Any]

    @property
    def name(self) -> str:
        return normalized(self.path[-1])


@dataclass(frozen=True)
class Operation:
    method: str
    path: str
    definition: dict[str, Any]
    request: dict[str, Any]
    response: dict[str, Any]


@dataclass(frozen=True)
class QueryMapping:
    operation: Operation
    question: tuple[str, ...]
    answer: SchemaField | None
    sources: SchemaField | None

    @property
    def score(self) -> int:
        return (
            4 * (self.answer is not None)
            + 3 * (self.sources is not None)
            + 2 * bool(QUERY_PATH.search(self.operation.path))
            - 6 * bool(OTHER_PURPOSE_PATH.search(self.operation.path))
        )


@dataclass
class InferredApi:
    url: str
    options: dict[str, Any]
    auth: dict[str, str] = field(default_factory=dict)
    alternatives: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def normalized(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def listing(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def merged(schemas: list[dict[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for schema in schemas:
        properties = {**mapping(result.get("properties")), **mapping(schema.get("properties"))}
        required = [*listing(result.get("required")), *listing(schema.get("required"))]
        result = {**result, **schema, "properties": properties, "required": required}
    return result


def has_type(schema: dict[str, Any], expected: str) -> bool:
    declared = schema.get("type")
    return expected in declared if isinstance(declared, list) else declared == expected


def best_field(fields: list[SchemaField], names: tuple[str, ...]) -> SchemaField | None:
    named = [candidate for candidate in fields if candidate.name in names]
    return min(named, key=lambda item: (names.index(item.name), len(item.path)), default=None)


class OpenApiDocument:
    def __init__(self, document: Any) -> None:
        self.root = mapping(document)
        if not str(self.root.get("openapi", "")).startswith("3."):
            raise ConfigurationError("the schema is not an OpenAPI 3 document")

    def resolve(self, value: Any, hops: int = MAX_REFERENCE_HOPS) -> dict[str, Any]:
        schema = mapping(value)
        if hops == 0:
            return {}
        if isinstance(schema.get("$ref"), str):
            return self.resolve(self._referenced(schema["$ref"]), hops - 1)
        variants = listing(schema.get("anyOf")) or listing(schema.get("oneOf"))
        if variants:
            chosen = next((v for v in variants if not has_type(mapping(v), "null")), None)
            return self.resolve(chosen, hops - 1)
        if listing(schema.get("allOf")):
            own = {key: item for key, item in schema.items() if key != "allOf"}
            return merged([self.resolve(part, hops - 1) for part in [*schema["allOf"], own]])
        return schema

    def _referenced(self, reference: str) -> dict[str, Any]:
        node: Any = self.root
        for key in reference.removeprefix("#/").split("/"):
            node = mapping(node).get(key.replace("~1", "/").replace("~0", "~"))
        return mapping(node)

    def fields(self, schema: dict[str, Any], through_lists: bool) -> Iterator[SchemaField]:
        pending: deque[tuple[tuple[str, ...], dict[str, Any]]] = deque([((), self.resolve(schema))])
        seen = 0
        while pending and seen < MAX_FIELDS:
            path, current = pending.popleft()
            children = {key: self.resolve(value) for key, value in mapping(current.get("properties")).items()}
            if through_lists and has_type(current, "array"):
                item = self.resolve(current.get("items"))
                if mapping(item.get("properties")):
                    children = {"0": item}
            for key, child in children.items():
                seen += 1
                child_path = (*path, key)
                yield SchemaField(child_path, child)
                holds_sources = has_type(child, "array") and normalized(key) in SOURCE_NAMES
                is_stream_part = normalized(key) == "delta"
                if len(child_path) < MAX_FIELD_DEPTH and not holds_sources and not is_stream_part:
                    pending.append((child_path, child))

    def operations(self) -> Iterator[Operation]:
        for path, item in mapping(self.root.get("paths")).items():
            if not path.startswith("/"):
                continue
            for method in ("get", "post", "delete"):
                definition = mapping(mapping(item).get(method))
                if definition:
                    yield Operation(
                        method.upper(),
                        path,
                        definition,
                        self._query_parameters(definition) if method == "get" else self._body(definition),
                        self._success(definition),
                    )

    def _json_content(self, holder: Any) -> dict[str, Any]:
        content = mapping(self.resolve(holder).get("content"))
        return self.resolve(mapping(content.get("application/json")).get("schema"))

    def _body(self, definition: dict[str, Any]) -> dict[str, Any]:
        return self._json_content(definition.get("requestBody"))

    def _success(self, definition: dict[str, Any]) -> dict[str, Any]:
        responses = mapping(definition.get("responses"))
        code = next((code for code in sorted(responses) if code.upper().startswith("2")), "default")
        return self._json_content(responses.get(code))

    def _query_parameters(self, definition: dict[str, Any]) -> dict[str, Any]:
        parameters = [self.resolve(parameter) for parameter in listing(definition.get("parameters"))]
        in_query = {str(p.get("name")): p for p in parameters if p.get("in") == "query"}
        return {
            "type": "object",
            "properties": {name: mapping(p.get("schema")) for name, p in in_query.items()},
            "required": [name for name, p in in_query.items() if p.get("required")],
        }


class ApiInference:
    def __init__(self, document: Any, target: str, with_identities: bool) -> None:
        self.document = OpenApiDocument(document)
        self.with_identities = with_identities
        self.warnings: list[str] = []
        parts = urlsplit(target)
        self.prefix = self._server_prefix(parts.netloc)
        self.base = f"{parts.scheme}://{parts.netloc}{self.prefix}"
        self.target_path = parts.path.rstrip("/")

    def run(self) -> InferredApi:
        operations = list(self.document.operations())
        candidates = sorted(
            filter(None, map(self._query_mapping, operations)),
            key=lambda item: (-item.score, len(item.operation.path)),
        )
        chosen = self._choose(candidates)
        operation = chosen.operation
        options: dict[str, Any] = {
            "method": operation.method,
            "request_template": self._template(
                operation.request, {chosen.question: "{prompt}"}, "request_template"
            ),
            **self._response_options(chosen),
            **self._ingestion_options(operations),
        }
        return InferredApi(
            url=self.base + operation.path,
            options=options,
            auth=self._auth(operation),
            alternatives=[
                f"{c.operation.method} {c.operation.path}"
                for c in candidates
                if c is not chosen and c.score > 0
            ],
            warnings=self.warnings,
        )

    def _server_prefix(self, authority: str) -> str:
        servers = listing(self.document.root.get("servers"))
        declared = str(mapping(servers[0]).get("url", "")) if servers else ""
        parts = urlsplit(declared)
        if "{" in declared:
            self.warnings.append(f"the server URL {declared} has variables and was ignored")
            return ""
        if parts.netloc and parts.netloc != authority:
            self.warnings.append(f"the schema names another server ({parts.netloc}), which was ignored")
        if parts.path and not parts.path.startswith("/"):
            self.warnings.append(f"the server URL {declared} is not an absolute path and was ignored")
            return ""
        return parts.path.rstrip("/")

    def _query_mapping(self, operation: Operation) -> QueryMapping | None:
        if operation.method == "DELETE" or "{" in operation.path:
            return None
        requested = list(self.document.fields(operation.request, through_lists=False))
        question = best_field([f for f in requested if has_type(f.schema, "string")], QUESTION_NAMES)
        if question is None:
            question = next(
                (f for f in requested if f.name == "messages" and has_type(f.schema, "array")), None
            )
        if question is None:
            return None
        returned = list(self.document.fields(operation.response, through_lists=True))
        return QueryMapping(
            operation,
            question.path,
            best_field([f for f in returned if has_type(f.schema, "string")], ANSWER_NAMES),
            best_field([f for f in returned if has_type(f.schema, "array")], SOURCE_NAMES),
        )

    def _choose(self, candidates: list[QueryMapping]) -> QueryMapping:
        if self.target_path not in {"", self.prefix}:
            for candidate in candidates:
                if self.target_path in {candidate.operation.path, self.prefix + candidate.operation.path}:
                    return candidate
            reason = f"{self.target_path} does not take a question in this schema"
        elif candidates and candidates[0].score > 0:
            return candidates[0]
        else:
            reason = "no operation of this schema looks like a RAG query"
        names = ", ".join(c.operation.path for c in candidates[:10]) or "none"
        raise ConfigurationError(f"{reason}; operations accepting text: {names}")

    def _template(
        self, schema: dict[str, Any], values: dict[tuple[str, ...], Any], label: str
    ) -> dict[str, Any]:
        resolved = self.document.resolve(schema)
        required = listing(resolved.get("required"))
        template: dict[str, Any] = {}
        for name, raw in mapping(resolved.get("properties")).items():
            child = self.document.resolve(raw)
            nested = {path[1:]: value for path, value in values.items() if path[0] == name}
            if () in nested:
                is_conversation = has_type(child, "array")
                template[name] = [{"role": "user", "content": nested[()]}] if is_conversation else nested[()]
            elif nested:
                template[name] = self._template(child, nested, f"{label}.{name}")
            elif self._is_identity(name, child, name in required):
                template[name] = "{identity}"
            elif has_type(child, "boolean") and SOURCES_FLAG.match(normalized(name)):
                template[name] = True
            elif has_type(child, "boolean") and normalized(name) == "stream":
                template[name] = False
            elif name in required:
                known = self._known_value(mapping(raw), child)
                if known is not None:
                    template[name] = known
                elif has_type(child, "object") and label.count(".") < MAX_FIELD_DEPTH:
                    template[name] = self._template(child, {}, f"{label}.{name}")
                else:
                    self.warnings.append(f"set the required field {name!r} in {label}")
        return template

    def _is_identity(self, name: str, schema: dict[str, Any], required: bool) -> bool:
        wanted = self.with_identities or required
        return wanted and normalized(name) in IDENTITY_NAMES and has_type(schema, "string")

    @staticmethod
    def _known_value(raw: dict[str, Any], resolved: dict[str, Any]) -> Any:
        for schema in (raw, resolved):
            for key in ("default", "const", "example"):
                if schema.get(key) is not None:
                    return schema[key]
            for key in ("enum", "examples"):
                values = schema.get(key)
                if isinstance(values, list) and values:
                    return values[0]
        return None

    def _response_options(self, chosen: QueryMapping) -> dict[str, Any]:
        options: dict[str, Any] = {}
        if chosen.answer is None:
            self.warnings.append("the schema does not describe the answer; set response_path")
        else:
            options["response_path"] = ".".join(chosen.answer.path)
        if chosen.sources is None:
            self.warnings.append(
                "the schema does not describe retrieved sources; set sources_path if the API returns them"
            )
            return options
        options["sources_path"] = ".".join(chosen.sources.path)
        item = self.document.resolve(chosen.sources.schema.get("items"))
        properties = [
            SchemaField((name,), self.document.resolve(child))
            for name, child in mapping(item.get("properties")).items()
        ]
        if not properties:
            return options
        text = best_field(properties, TEXT_NAMES)
        if text is None:
            self.warnings.append("the schema does not describe the text of a source; set source_text_field")
        else:
            options["source_text_field"] = text.path[0]
        metadata = best_field(properties, METADATA_NAMES)
        if metadata is not None:
            options["source_metadata_field"] = metadata.path[0]
        return options

    def _ingestion_options(self, operations: list[Operation]) -> dict[str, Any]:
        for operation in operations:
            if operation.method != "POST" or "{" in operation.path:
                continue
            if not INGESTION_PATH.search(operation.path):
                continue
            requested = list(self.document.fields(operation.request, through_lists=False))
            text = best_field([f for f in requested if has_type(f.schema, "string")], TEXT_NAMES)
            if text is None:
                continue
            returned = list(self.document.fields(operation.response, through_lists=False))
            identifier = best_field(returned, DOCUMENT_ID_NAMES)
            deletion = next(
                (
                    o.path
                    for o in operations
                    if o.method == "DELETE"
                    and re.fullmatch(re.escape(operation.path) + r"/\{[^/{}]+\}", o.path)
                ),
                None,
            )
            if identifier is None or deletion is None:
                self.warnings.append(
                    f"{operation.path} seems to ingest documents, but the schema does not show how to delete "
                    "them; set the ingestion and deletion options by hand"
                )
                return {}
            values: dict[tuple[str, ...], Any] = {text.path: "{text}"}
            for candidate in requested:
                if len(candidate.path) > 1:
                    continue
                if candidate.name in METADATA_NAMES and has_type(candidate.schema, "object"):
                    values[candidate.path] = "{metadata}"
                elif candidate.name in DOCUMENT_LABEL_NAMES and has_type(candidate.schema, "string"):
                    values[candidate.path] = "{name}"
            return {
                "ingest_url": self.base + operation.path,
                "ingest_template": self._template(operation.request, values, "ingest_template"),
                "ingest_id_path": ".".join(identifier.path),
                "delete_url": self.base + re.sub(r"\{[^/{}]+\}$", "{id}", deletion),
            }
        return {}

    def _auth(self, operation: Operation) -> dict[str, str]:
        requirements = listing(operation.definition.get("security", self.document.root.get("security")))
        if not requirements:
            self.warnings.append("the schema declares no authentication; add auth if the API requires it")
            return {}
        declared = mapping(mapping(self.document.root.get("components")).get("securitySchemes"))
        bearer: dict[str, str] = {}
        for requirement in requirements:
            if len(mapping(requirement)) != 1:
                continue
            scheme = self.document.resolve(declared.get(next(iter(requirement))))
            kind = scheme.get("type")
            if kind == "apiKey" and scheme.get("in") == "header":
                return {"type": "header", "header": str(scheme.get("name"))}
            if kind in ("oauth2", "openIdConnect") or (
                kind == "http" and str(scheme.get("scheme")).lower() == "bearer"
            ):
                bearer = {"type": "bearer"}
        if not bearer:
            self.warnings.append(
                "the declared authentication is not supported automatically; set auth by hand"
            )
        return bearer


def infer_api(document: Any, target: str, with_identities: bool) -> InferredApi:
    return ApiInference(document, target, with_identities).run()
