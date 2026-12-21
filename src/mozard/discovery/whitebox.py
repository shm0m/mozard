from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from types import BuiltinFunctionType, FunctionType, MethodType, ModuleType
from typing import Any

from mozard.core.fingerprint import template_fingerprint
from mozard.core.models import Component, ComponentKind

MAX_DEPTH = 24
MAX_NODES = 5000
MAX_CONTAINER_ITEMS = 50

FRAMEWORK_ROOTS = {
    "langchain": "langchain",
    "llama_index": "llamaindex",
    "haystack": "haystack",
    "semantic_kernel": "semantic-kernel",
}
PROVIDERS = (
    "openai",
    "anthropic",
    "mistral",
    "gemini",
    "google",
    "ollama",
    "vllm",
    "cohere",
    "huggingface",
    "chroma",
    "qdrant",
    "pinecone",
    "weaviate",
    "milvus",
    "faiss",
    "pgvector",
    "postgres",
)
CLIENT_LIBRARY = "client-library"
CLIENT_LIBRARIES = frozenset(
    {
        "anthropic",
        "chromadb",
        "cohere",
        "faiss",
        "google",
        "httpx",
        "mistralai",
        "ollama",
        "openai",
        "pinecone",
        "pymilvus",
        "qdrant_client",
        "weaviate",
    }
)
CLIENT_RULES: dict[str, tuple[ComponentKind, re.Pattern[str]]] = {
    "anthropic": (ComponentKind.LLM, re.compile(r"^(Async)?Anthropic$")),
    "chromadb": (ComponentKind.VECTOR_STORE, re.compile(r"^(Async)?(Client|Collection)$")),
    "faiss": (ComponentKind.VECTOR_STORE, re.compile(r"^Index")),
    "openai": (ComponentKind.LLM, re.compile(r"^(Async)?(Azure)?OpenAI$")),
    "qdrant_client": (ComponentKind.VECTOR_STORE, re.compile(r"^(Async)?QdrantClient$")),
}
COMPOSITE_CLASS = re.compile(r"(Message|Helper|Chain|Engine|Data|Index|Config|Extension)$")
KIND_RULES: tuple[tuple[ComponentKind, re.Pattern[str]], ...] = (
    (ComponentKind.ACCESS_CONTROL, re.compile(r"AccessControl|Permission|Authoriz|Acl$|RBAC|TenantGuard")),
    (
        ComponentKind.METADATA_FILTER,
        re.compile(r"MetadataFilters?$|ExactMatchFilter|^FieldCondition$|^Filter$"),
    ),
    (ComponentKind.RERANKER, re.compile(r"Rerank|Ranker$|CrossEncoder", re.IGNORECASE)),
    (ComponentKind.RETRIEVER, re.compile(r"Retriever")),
    (ComponentKind.PROMPT_TEMPLATE, re.compile(r"Prompt(Template|Builder)")),
    (ComponentKind.EMBEDDING, re.compile(r"Embedding|Embedder$")),
    (
        ComponentKind.VECTOR_STORE,
        re.compile(
            r"VectorStore|VectorDB|MemoryStoreBase$|^(Chroma|Qdrant|FAISS|Pinecone|Weaviate|Milvus|PGVector)$"
            r"|^(Chroma|InMemory|Milvus|Pgvector|Pinecone|Qdrant|Weaviate)DocumentStore$"
        ),
    ),
    (ComponentKind.CHUNKER, re.compile(r"Splitter|NodeParser|Chunker")),
    (ComponentKind.LOADER, re.compile(r"Loader$|Reader$|Converter$")),
    (ComponentKind.LLM, re.compile(r"^Chat[A-Z]|ChatModel|LLM$|^LLM|Generator$|ChatCompletion")),
)
MODEL_ATTRIBUTES = ("model_name", "model", "model_id", "ai_model_id", "deployment_name")
FILTER_ATTRIBUTES = ("filter", "filters", "expr", "where", "pre_filter", "namespace")
THRESHOLD_ATTRIBUTES = ("score_threshold", "similarity_cutoff")
SECRET_NAME = re.compile(r"(api_?key|token|secret|password)$", re.IGNORECASE)
CONTEXT_SLOT = re.compile(
    r"\{\s*\$?(context|context_str|documents|sources)\b|\{%-?\s*for\s+\w+\s+in\s+(context|documents|sources)\b"
)
CONTEXT_DELIMITER = re.compile(r"<\w*context\w*>|```|-{3,}|={3,}|\"\"\"|\[CONTEXT\]|###", re.IGNORECASE)
SKIPPED_TYPES = (
    ModuleType,
    BuiltinFunctionType,
    type,
    str,
    bytes,
    int,
    float,
    bool,
)


def _module_root(obj: Any) -> str:
    return type(obj).__module__.split(".", maxsplit=1)[0]


def _classify(obj: Any) -> ComponentKind | None:
    for cls in type(obj).__mro__[:-1]:
        if COMPOSITE_CLASS.search(cls.__name__):
            continue
        for kind, pattern in KIND_RULES:
            if pattern.search(cls.__name__):
                return kind
    return None


def _classify_client(obj: Any) -> ComponentKind | None:
    rule = CLIENT_RULES.get(_module_root(obj))
    return rule[0] if rule and rule[1].search(type(obj).__name__) else None


def _framework(module_root: str) -> str:
    if module_root in CLIENT_LIBRARIES:
        return CLIENT_LIBRARY
    return next(
        (name for prefix, name in FRAMEWORK_ROOTS.items() if module_root.startswith(prefix)), "custom"
    )


def _provider(module: str, class_name: str) -> str:
    haystack = f"{module}.{class_name}".lower()
    return next((provider for provider in PROVIDERS if provider in haystack), "unknown")


def _children(obj: Any) -> Iterator[tuple[str, Any]]:
    if isinstance(obj, dict):
        for index, (key, value) in enumerate(obj.items()):
            if index >= MAX_CONTAINER_ITEMS:
                return
            yield str(key), value
        return
    if isinstance(obj, list | tuple | set | frozenset):
        for index, value in enumerate(obj):
            if index >= MAX_CONTAINER_ITEMS:
                return
            yield str(index), value
        return
    if isinstance(obj, MethodType):
        yield "__self__", obj.__self__
        return
    if isinstance(obj, FunctionType):
        for name, cell in zip(obj.__code__.co_freevars, obj.__closure__ or (), strict=True):
            try:
                yield name, cell.cell_contents
            except ValueError:
                continue
        return
    attributes = getattr(obj, "__dict__", None)
    if isinstance(attributes, dict):
        yield from attributes.items()
    slots = getattr(type(obj), "__slots__", ())
    for slot in (slots,) if isinstance(slots, str) else slots:
        if not slot.startswith("__") and hasattr(obj, slot):
            yield slot, getattr(obj, slot)


def _first_attribute(obj: Any, names: tuple[str, ...]) -> Any:
    attributes = obj if isinstance(obj, dict) else getattr(obj, "__dict__", {})
    candidates = (candidate for name in names for candidate in (name, f"_{name}"))
    return next((attributes[name] for name in candidates if attributes.get(name) is not None), None)


def _message_text(message: Any) -> str:
    content = _first_attribute(message, ("content", "blocks"))
    if isinstance(content, str):
        return content
    parts = content if isinstance(content, list | tuple) else ()
    return "\n".join(text for part in parts if isinstance(text := getattr(part, "text", None), str))


def _template_text(obj: Any) -> str:
    template = _first_attribute(
        obj, ("template", "template_str", "message_templates", "messages", "prompt_template_config")
    )
    if isinstance(template, list | tuple):
        return "\n".join(filter(None, map(_message_text, template)))
    if not isinstance(template, str):
        template = _first_attribute(template, ("template",))
    return template if isinstance(template, str) else ""


def _retriever_details(obj: Any) -> dict[str, str]:
    search = _first_attribute(obj, ("search_kwargs",)) or {}
    top_k = _first_attribute(search, ("k",)) or _first_attribute(obj, ("similarity_top_k", "top_k", "k"))
    has_filter = _first_attribute(search, FILTER_ATTRIBUTES) or _first_attribute(obj, FILTER_ATTRIBUTES)
    threshold = _first_attribute(search, THRESHOLD_ATTRIBUTES)
    if threshold is None:
        threshold = _first_attribute(obj, THRESHOLD_ATTRIBUTES)
    details = {
        "metadata_filter": "present" if has_filter else "absent",
        "score_threshold": "absent" if threshold is None else str(threshold),
    }
    return details if top_k is None else details | {"top_k": str(top_k)}


def _component_details(obj: Any, kind: ComponentKind) -> dict[str, str]:
    details: dict[str, str] = {"class": f"{type(obj).__module__}.{type(obj).__qualname__}"}
    model = _first_attribute(obj, MODEL_ATTRIBUTES)
    if isinstance(model, str):
        details["model"] = model
    if kind is ComponentKind.CHUNKER:
        for name in ("chunk_size", "chunk_overlap"):
            value = _first_attribute(obj, (name,))
            if isinstance(value, int):
                details[name] = str(value)
    if kind is ComponentKind.RETRIEVER:
        details |= _retriever_details(obj)
    if kind is ComponentKind.PROMPT_TEMPLATE and (template := _template_text(obj)):
        details["has_context_slot"] = str(bool(CONTEXT_SLOT.search(template))).lower()
        details["context_delimited"] = str(bool(CONTEXT_DELIMITER.search(template))).lower()
        details["length"] = str(len(template))
        details["shingles"] = template_fingerprint(template)
    return details


@dataclass
class GraphWalk:
    components: list[Component] = field(default_factory=list)
    frameworks: set[str] = field(default_factory=set)
    secret_paths: list[str] = field(default_factory=list)
    postprocessor_threshold: str | None = None
    visited: int = 0
    truncated: bool = False

    def record(self, obj: Any, kind: ComponentKind, path: str) -> None:
        framework = _framework(_module_root(obj))
        if framework != CLIENT_LIBRARY:
            self.frameworks.add(framework)
        self.components.append(
            Component(
                kind=kind,
                name=type(obj).__name__,
                provider=_provider(type(obj).__module__, type(obj).__name__),
                source="whitebox",
                details={"framework": framework, "path": path, **_component_details(obj, kind)},
            )
        )

    def apply_postprocessor_threshold(self) -> None:
        for component in self.components:
            if self.postprocessor_threshold and component.details.get("score_threshold") == "absent":
                component.details["score_threshold"] = self.postprocessor_threshold


def inspect_object_graph(root: Any) -> list[Component]:
    walk = GraphWalk()
    seen: set[int] = set()
    queue: deque[tuple[str, Any, int, bool]] = deque([("root", root, 0, False)])
    while queue and walk.visited < MAX_NODES:
        path, obj, depth, owned = queue.popleft()
        if id(obj) in seen or obj is None:
            continue
        seen.add(id(obj))
        walk.visited += 1
        kind = _classify(obj) or (None if owned else _classify_client(obj))
        if kind is not None:
            walk.record(obj, kind, path)
        if type(obj).__name__.endswith("Postprocessor"):
            cutoff = _first_attribute(obj, THRESHOLD_ATTRIBUTES)
            if cutoff is not None:
                walk.postprocessor_threshold = str(cutoff)
        if _module_root(obj) in CLIENT_LIBRARIES:
            continue
        if depth >= MAX_DEPTH:
            walk.truncated = True
            continue
        masks_secrets = "Secret" in type(obj).__name__
        for name, child in _children(obj):
            child_path = f"{path}.{name}"
            if isinstance(child, str):
                if not masks_secrets and SECRET_NAME.search(name) and len(child) >= 8:
                    walk.secret_paths.append(child_path)
                continue
            if not isinstance(child, SKIPPED_TYPES):
                queue.append((child_path, child, depth + 1, kind is not None))
    walk.apply_postprocessor_threshold()
    summary = Component(
        kind=ComponentKind.FRAMEWORK,
        name="object-graph",
        provider=",".join(sorted(walk.frameworks)) or ("custom" if walk.components else "none"),
        source="whitebox",
        details={
            "nodes_visited": str(walk.visited),
            "truncated": str(walk.truncated or bool(queue)).lower(),
            "plaintext_secret_paths": ",".join(walk.secret_paths),
        },
    )
    return [summary, *walk.components]
