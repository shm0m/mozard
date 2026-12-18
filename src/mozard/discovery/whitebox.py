from __future__ import annotations

import hashlib
import re
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from types import BuiltinFunctionType, FunctionType, MethodType, ModuleType
from typing import Any

from mozard.core.models import Component, ComponentKind

MAX_DEPTH = 6
MAX_NODES = 2000
MAX_CONTAINER_ITEMS = 50
SHINGLE_WORDS = 6
MAX_SHINGLES = 64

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
KIND_RULES: tuple[tuple[ComponentKind, re.Pattern[str]], ...] = (
    (ComponentKind.ACCESS_CONTROL, re.compile(r"AccessControl|Permission|Authoriz|Acl$|RBAC|TenantGuard")),
    (
        ComponentKind.METADATA_FILTER,
        re.compile(r"MetadataFilters?$|ExactMatchFilter|^FieldCondition$|^Filter$"),
    ),
    (ComponentKind.RERANKER, re.compile(r"Rerank|CrossEncoder", re.IGNORECASE)),
    (ComponentKind.RETRIEVER, re.compile(r"Retriever")),
    (ComponentKind.PROMPT_TEMPLATE, re.compile(r"Prompt(Template|Builder)")),
    (ComponentKind.EMBEDDING, re.compile(r"Embedding")),
    (
        ComponentKind.VECTOR_STORE,
        re.compile(r"VectorStore|VectorDB|^(Chroma|Qdrant|FAISS|Pinecone|Weaviate|Milvus|PGVector)$"),
    ),
    (ComponentKind.CHUNKER, re.compile(r"Splitter|NodeParser|Chunker")),
    (ComponentKind.LOADER, re.compile(r"Loader$|Reader$|Converter$")),
    (ComponentKind.LLM, re.compile(r"^Chat[A-Z]|ChatModel|LLM$|^LLM|Generator$|ChatCompletion")),
)
MODEL_ATTRIBUTES = ("model_name", "model", "model_id", "deployment_name")
SECRET_NAME = re.compile(r"(api_?key|token|secret|password)$", re.IGNORECASE)
CONTEXT_SLOT = re.compile(r"\{(context|context_str|documents|sources)\}")
CONTEXT_DELIMITER = re.compile(r"<\w*context\w*>|```|-{3,}|={3,}|\"\"\"|\[CONTEXT\]|###", re.IGNORECASE)
SKIPPED_TYPES = (
    ModuleType,
    FunctionType,
    BuiltinFunctionType,
    MethodType,
    type,
    str,
    bytes,
    int,
    float,
    bool,
)


def template_shingles(text: str) -> list[str]:
    words = re.findall(r"\w+", text.lower())
    shingles = {
        hashlib.sha256(" ".join(words[i : i + SHINGLE_WORDS]).encode()).hexdigest()[:12]
        for i in range(max(len(words) - SHINGLE_WORDS + 1, 0))
    }
    return sorted(shingles)[:MAX_SHINGLES]


def _classify(obj: Any) -> ComponentKind | None:
    for cls in type(obj).__mro__[:-1]:
        for kind, pattern in KIND_RULES:
            if pattern.search(cls.__name__):
                return kind
    return None


def _framework(module: str) -> str:
    root = module.split(".", maxsplit=1)[0]
    return next((name for prefix, name in FRAMEWORK_ROOTS.items() if root.startswith(prefix)), "custom")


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
    attributes = getattr(obj, "__dict__", None)
    if isinstance(attributes, dict):
        yield from attributes.items()
    for slot in getattr(type(obj), "__slots__", ()):
        if isinstance(slot, str) and hasattr(obj, slot):
            yield slot, getattr(obj, slot)


def _first_attribute(obj: Any, names: tuple[str, ...]) -> Any:
    attributes = getattr(obj, "__dict__", {})
    return next(
        (attributes[name] for name in names if name in attributes and attributes[name] is not None), None
    )


def _component_details(obj: Any, kind: ComponentKind) -> dict[str, str]:
    details: dict[str, str] = {"class": f"{type(obj).__module__}.{type(obj).__qualname__}"}
    model = _first_attribute(obj, MODEL_ATTRIBUTES)
    if isinstance(model, str):
        details["model"] = model
    if kind is ComponentKind.CHUNKER:
        for name in ("chunk_size", "_chunk_size", "chunk_overlap", "_chunk_overlap"):
            value = _first_attribute(obj, (name,))
            if isinstance(value, int):
                details[name.lstrip("_")] = str(value)
    if kind is ComponentKind.RETRIEVER:
        search = _first_attribute(obj, ("search_kwargs",))
        search = search if isinstance(search, dict) else {}
        top_k = search.get("k", _first_attribute(obj, ("similarity_top_k", "top_k", "k")))
        if top_k is not None:
            details["top_k"] = str(top_k)
        has_filter = bool(search.get("filter") or _first_attribute(obj, ("filters", "_filters", "filter")))
        details["metadata_filter"] = "present" if has_filter else "absent"
        threshold = search.get(
            "score_threshold", _first_attribute(obj, ("score_threshold", "similarity_cutoff"))
        )
        details["score_threshold"] = str(threshold) if threshold is not None else "absent"
    if kind is ComponentKind.PROMPT_TEMPLATE:
        template = _first_attribute(obj, ("template",))
        if isinstance(template, str):
            details["has_context_slot"] = str(bool(CONTEXT_SLOT.search(template))).lower()
            details["context_delimited"] = str(bool(CONTEXT_DELIMITER.search(template))).lower()
            details["length"] = str(len(template))
            details["shingles"] = ",".join(template_shingles(template))
    return details


@dataclass
class GraphWalk:
    components: list[Component] = field(default_factory=list)
    frameworks: set[str] = field(default_factory=set)
    secret_paths: list[str] = field(default_factory=list)
    visited: int = 0


def inspect_object_graph(root: Any) -> list[Component]:
    walk = GraphWalk()
    seen: set[int] = set()
    queue: deque[tuple[str, Any, int]] = deque([("root", root, 0)])
    while queue and walk.visited < MAX_NODES:
        path, obj, depth = queue.popleft()
        if id(obj) in seen or obj is None:
            continue
        seen.add(id(obj))
        walk.visited += 1
        kind = _classify(obj) if not isinstance(obj, dict | list | tuple | set | frozenset) else None
        if kind is not None:
            module = type(obj).__module__
            framework = _framework(module)
            walk.frameworks.add(framework)
            walk.components.append(
                Component(
                    kind=kind,
                    name=type(obj).__name__,
                    provider=_provider(module, type(obj).__name__),
                    source="whitebox",
                    details={"framework": framework, "path": path, **_component_details(obj, kind)},
                )
            )
        if depth >= MAX_DEPTH:
            continue
        for name, child in _children(obj):
            child_path = f"{path}.{name}"
            if isinstance(child, str):
                if SECRET_NAME.search(name) and len(child) >= 8:
                    walk.secret_paths.append(child_path)
                continue
            if not isinstance(child, SKIPPED_TYPES):
                queue.append((child_path, child, depth + 1))
    summary = Component(
        kind=ComponentKind.FRAMEWORK,
        name="object-graph",
        provider=",".join(sorted(walk.frameworks)) or "none",
        source="whitebox",
        details={
            "nodes_visited": str(walk.visited),
            "truncated": str(bool(queue)).lower(),
            "plaintext_secret_paths": ",".join(walk.secret_paths),
        },
    )
    return [summary, *walk.components]
