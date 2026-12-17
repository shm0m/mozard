from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from mozard.connectors.base import RagConnector, VectorStoreInspector
from mozard.connectors.pgvector import PgVectorInspector
from mozard.connectors.providers import PRESETS, build_http, preset_factory
from mozard.connectors.vector_stores import (
    ChromaInspector,
    MilvusInspector,
    PineconeInspector,
    QdrantInspector,
    WeaviateInspector,
)
from mozard.core.config import ApiTargetConfig, VectorStoreConfig
from mozard.core.errors import ConfigurationError
from mozard.core.http import GuardedHttpClient

RagFactory = Callable[[ApiTargetConfig, GuardedHttpClient], RagConnector]
VectorStoreFactory = Callable[[VectorStoreConfig, GuardedHttpClient], VectorStoreInspector]


@dataclass(frozen=True)
class RagConnectorSpec:
    name: str
    description: str
    factory: RagFactory


@dataclass(frozen=True)
class VectorStoreSpec:
    name: str
    description: str
    factory: VectorStoreFactory


PRESET_DESCRIPTIONS = {
    "openai": "OpenAI Chat Completions API",
    "openai-compatible": "Any OpenAI-compatible Chat Completions endpoint",
    "mistral": "Mistral AI chat completions (OpenAI-compatible)",
    "vllm": "vLLM OpenAI-compatible server",
    "anthropic": "Anthropic Messages API",
    "gemini": "Google Gemini generateContent API",
    "ollama": "Ollama native chat API",
}


class ConnectorRegistry:
    def __init__(self) -> None:
        self.rag: dict[str, RagConnectorSpec] = {}
        self.vector_stores: dict[str, VectorStoreSpec] = {}

    def register(self, spec: RagConnectorSpec | VectorStoreSpec) -> None:
        if spec.name in self.rag or spec.name in self.vector_stores:
            raise ConfigurationError(f"connector {spec.name!r} is already registered")
        if isinstance(spec, RagConnectorSpec):
            self.rag[spec.name] = spec
        else:
            self.vector_stores[spec.name] = spec

    def create_rag(self, config: ApiTargetConfig, http: GuardedHttpClient) -> RagConnector:
        spec = self.rag.get(config.connector)
        if spec is None:
            raise ConfigurationError(
                f"unknown RAG connector {config.connector!r}; available: {sorted(self.rag)}"
            )
        return spec.factory(config, http)

    def create_vector_store(self, config: VectorStoreConfig, http: GuardedHttpClient) -> VectorStoreInspector:
        spec = self.vector_stores.get(config.connector)
        if spec is None:
            raise ConfigurationError(
                f"unknown vector store connector {config.connector!r}; available: {sorted(self.vector_stores)}"
            )
        return spec.factory(config, http)


def default_registry() -> ConnectorRegistry:
    registry = ConnectorRegistry()
    registry.register(
        RagConnectorSpec("http", "Generic JSON HTTP RAG API driven by request templates", build_http)
    )
    for name in PRESETS:
        registry.register(RagConnectorSpec(name, PRESET_DESCRIPTIONS[name], preset_factory(name)))
    registry.register(VectorStoreSpec("qdrant", "Qdrant REST API inspection (read-only)", QdrantInspector))
    registry.register(VectorStoreSpec("chroma", "Chroma v2 REST API inspection (read-only)", ChromaInspector))
    registry.register(
        VectorStoreSpec("weaviate", "Weaviate REST API inspection (read-only)", WeaviateInspector)
    )
    registry.register(VectorStoreSpec("milvus", "Milvus v2 REST API inspection (read-only)", MilvusInspector))
    registry.register(
        VectorStoreSpec(
            "pinecone", "Pinecone control and data plane inspection (read-only)", PineconeInspector
        )
    )
    registry.register(
        VectorStoreSpec(
            "pgvector", "PostgreSQL pgvector inspection over read-only SQL sessions", PgVectorInspector
        )
    )
    return registry
