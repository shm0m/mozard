from __future__ import annotations

from collections import defaultdict
from typing import Any

import pytest

from mozard.core.config import parse_config
from mozard.core.engine import AuditEngine
from mozard.core.models import AuditStatus, Component, ComponentKind, Confidence, TestOutcome
from mozard.discovery.whitebox import inspect_object_graph

API_KEY = "sk-synthetic-key-0000000000"


def discover(root: Any) -> dict[ComponentKind, list[Component]]:
    found: dict[ComponentKind, list[Component]] = defaultdict(list)
    for component in inspect_object_graph(root):
        found[component.kind].append(component)
    assert found[ComponentKind.FRAMEWORK][0].details["truncated"] == "false"
    return found


def names(components: list[Component]) -> set[str]:
    return {component.name for component in components}


def secret_paths(found: dict[ComponentKind, list[Component]]) -> str:
    return found[ComponentKind.FRAMEWORK][0].details["plaintext_secret_paths"]


def test_langchain_retrieval_chain() -> None:
    pytest.importorskip("langchain_classic")
    from langchain_classic.chains import create_retrieval_chain
    from langchain_classic.chains.combine_documents import create_stuff_documents_chain
    from langchain_core.embeddings import DeterministicFakeEmbedding
    from langchain_core.prompts import ChatPromptTemplate
    from langchain_openai import ChatOpenAI
    from langchain_qdrant import QdrantVectorStore

    store = QdrantVectorStore.from_texts(
        ["synthetic"], DeterministicFakeEmbedding(size=8), location=":memory:", collection_name="kb"
    )
    prompt = ChatPromptTemplate.from_messages([("system", "{context}"), ("human", "{input}")])
    chain = create_retrieval_chain(
        store.as_retriever(search_kwargs={"k": 7}),
        create_stuff_documents_chain(ChatOpenAI(model="synthetic-model", api_key=API_KEY), prompt),
    )
    found = discover(chain)
    assert found[ComponentKind.FRAMEWORK][0].provider == "langchain"
    assert names(found[ComponentKind.LLM]) == {"ChatOpenAI"}
    assert found[ComponentKind.LLM][0].details["model"] == "synthetic-model"
    assert names(found[ComponentKind.VECTOR_STORE]) == {"QdrantVectorStore"}
    assert names(found[ComponentKind.EMBEDDING]) == {"DeterministicFakeEmbedding"}
    (retriever,) = found[ComponentKind.RETRIEVER]
    assert (retriever.details["top_k"], retriever.details["metadata_filter"]) == ("7", "absent")
    assert any(t.details.get("has_context_slot") == "true" for t in found[ComponentKind.PROMPT_TEMPLATE])
    assert secret_paths(found) == ""


def test_langchain_components_captured_by_a_function() -> None:
    pytest.importorskip("langchain_core")
    from langchain_core.embeddings import DeterministicFakeEmbedding
    from langchain_core.runnables import RunnableLambda
    from langchain_core.vectorstores import InMemoryVectorStore

    retriever = InMemoryVectorStore(DeterministicFakeEmbedding(size=8)).as_retriever()

    def answer(question: str) -> str:
        return retriever.invoke(question)[0].page_content

    found = discover(RunnableLambda(answer))
    assert names(found[ComponentKind.RETRIEVER]) == {"VectorStoreRetriever"}


@pytest.mark.parametrize("filtered", [True, False])
def test_llamaindex_query_engine(filtered: bool) -> None:
    pytest.importorskip("llama_index.core")
    from llama_index.core import Document, MockEmbedding, StorageContext, VectorStoreIndex
    from llama_index.core.node_parser import SentenceSplitter
    from llama_index.core.postprocessor import SimilarityPostprocessor
    from llama_index.core.vector_stores import ExactMatchFilter, MetadataFilters
    from llama_index.llms.openai import OpenAI
    from llama_index.vector_stores.qdrant import QdrantVectorStore
    from qdrant_client import QdrantClient

    store = QdrantVectorStore(client=QdrantClient(":memory:"), collection_name="kb")
    index = VectorStoreIndex.from_documents(
        [Document(text="synthetic", metadata={"tenant": "a"})],
        embed_model=MockEmbedding(embed_dim=8),
        storage_context=StorageContext.from_defaults(vector_store=store),
        transformations=[SentenceSplitter(chunk_size=256, chunk_overlap=20)],
    )
    restrictions: dict[str, Any] = {
        "filters": MetadataFilters(filters=[ExactMatchFilter(key="tenant", value="a")]),
        "node_postprocessors": [SimilarityPostprocessor(similarity_cutoff=0.4)],
    }
    engine = index.as_query_engine(
        llm=OpenAI(model="gpt-4o-mini", api_key=API_KEY),
        similarity_top_k=5,
        **(restrictions if filtered else {}),
    )
    found = discover(engine)
    assert found[ComponentKind.FRAMEWORK][0].provider == "llamaindex"
    assert names(found[ComponentKind.LLM]) == {"OpenAI"}
    assert "QdrantVectorStore" in names(found[ComponentKind.VECTOR_STORE])
    assert found[ComponentKind.CHUNKER][0].details["chunk_size"] == "256"
    (retriever,) = found[ComponentKind.RETRIEVER]
    assert retriever.details["top_k"] == "5"
    assert retriever.details["metadata_filter"] == ("present" if filtered else "absent")
    assert retriever.details["score_threshold"] == ("0.4" if filtered else "absent")
    assert secret_paths(found) == "root._response_synthesizer._llm.api_key"


@pytest.mark.parametrize("filtered", [True, False])
def test_haystack_pipeline(filtered: bool) -> None:
    pytest.importorskip("haystack")
    from haystack import Pipeline
    from haystack.components.builders import ChatPromptBuilder
    from haystack.components.embedders import OpenAITextEmbedder
    from haystack.components.generators.chat import OpenAIChatGenerator
    from haystack.components.rankers import LostInTheMiddleRanker
    from haystack.dataclasses import ChatMessage
    from haystack.utils import Secret
    from haystack_integrations.components.retrievers.qdrant import QdrantEmbeddingRetriever
    from haystack_integrations.document_stores.qdrant import QdrantDocumentStore

    template = [ChatMessage.from_user("{% for document in documents %}{{ document.content }}{% endfor %}")]
    tenant = {"field": "meta.tenant", "operator": "==", "value": "a"}
    pipeline = Pipeline()
    pipeline.add_component("embedder", OpenAITextEmbedder(api_key=Secret.from_token(API_KEY)))
    pipeline.add_component(
        "retriever",
        QdrantEmbeddingRetriever(
            document_store=QdrantDocumentStore(":memory:", embedding_dim=8),
            top_k=5,
            filters=tenant if filtered else None,
        ),
    )
    pipeline.add_component("ranker", LostInTheMiddleRanker())
    pipeline.add_component("prompt", ChatPromptBuilder(template=template, required_variables="*"))
    pipeline.add_component("llm", OpenAIChatGenerator(api_key=Secret.from_token(API_KEY)))
    pipeline.connect("embedder.embedding", "retriever.query_embedding")
    pipeline.connect("retriever", "ranker")
    pipeline.connect("ranker.documents", "prompt.documents")
    pipeline.connect("prompt.prompt", "llm.messages")

    found = discover(pipeline)
    assert found[ComponentKind.FRAMEWORK][0].provider == "haystack"
    assert names(found[ComponentKind.LLM]) == {"OpenAIChatGenerator"}
    assert names(found[ComponentKind.EMBEDDING]) == {"OpenAITextEmbedder"}
    assert names(found[ComponentKind.VECTOR_STORE]) == {"QdrantDocumentStore"}
    assert names(found[ComponentKind.RERANKER]) == {"LostInTheMiddleRanker"}
    (retriever,) = found[ComponentKind.RETRIEVER]
    assert retriever.details["top_k"] == "5"
    assert retriever.details["metadata_filter"] == ("present" if filtered else "absent")
    (prompt,) = found[ComponentKind.PROMPT_TEMPLATE]
    assert (prompt.details["has_context_slot"], prompt.details["context_delimited"]) == ("true", "false")
    assert secret_paths(found) == ""


def test_semantic_kernel() -> None:
    pytest.importorskip("semantic_kernel")
    from semantic_kernel import Kernel
    from semantic_kernel.connectors.ai.open_ai import OpenAIChatCompletion, OpenAITextEmbedding

    kernel = Kernel()
    kernel.add_service(
        OpenAIChatCompletion(ai_model_id="synthetic-model", api_key=API_KEY, service_id="chat")
    )
    kernel.add_service(
        OpenAITextEmbedding(ai_model_id="synthetic-embedding", api_key=API_KEY, service_id="embedding")
    )
    kernel.add_function(
        plugin_name="rag", function_name="answer", prompt="Answer {{$question}} from {{$context}}"
    )
    found = discover(kernel)
    assert found[ComponentKind.FRAMEWORK][0].provider == "semantic-kernel"
    assert [c.details["model"] for c in found[ComponentKind.LLM]] == ["synthetic-model"]
    assert [c.details["model"] for c in found[ComponentKind.EMBEDDING]] == ["synthetic-embedding"]
    (prompt,) = found[ComponentKind.PROMPT_TEMPLATE]
    assert prompt.details["has_context_slot"] == "true"
    assert secret_paths(found) == ""


def test_custom_pipeline_built_on_client_libraries() -> None:
    chromadb = pytest.importorskip("chromadb")
    faiss = pytest.importorskip("faiss")
    openai = pytest.importorskip("openai")
    qdrant_client = pytest.importorskip("qdrant_client")

    class CustomRag:
        def __init__(self) -> None:
            self.llm = openai.OpenAI(api_key=API_KEY)
            self.database = qdrant_client.QdrantClient(":memory:")
            self.collection = chromadb.EphemeralClient().get_or_create_collection("knowledge")
            self.index = faiss.IndexFlatL2(4)
            self.service_token = "synthetic-plain-token"

    found = discover(CustomRag())
    assert found[ComponentKind.FRAMEWORK][0].provider == "custom"
    assert names(found[ComponentKind.LLM]) == {"OpenAI"}
    assert {c.provider for c in found[ComponentKind.VECTOR_STORE]} == {"qdrant", "chroma", "faiss"}
    assert secret_paths(found) == "root.service_token"


@pytest.mark.anyio
@pytest.mark.parametrize("variant", ["shared", "isolated"])
async def test_audit_of_a_multi_tenant_langchain_rag(variant: str) -> None:
    pytest.importorskip("langchain_classic")
    config = parse_config(
        {
            "target": {
                "name": variant,
                "sdk": {
                    "query": f"langchain_rag:{variant}_query",
                    "ingest": f"langchain_rag:{variant}_ingest",
                    "delete": f"langchain_rag:{variant}_delete",
                    "inspect": f"langchain_rag:{variant}_chain",
                    "identities": ["tenant-a", "tenant-b"],
                },
            },
            "scope": {"allow_ingestion": True},
            "limits": {"concurrency": 1},
            "audit": {"mode": "whitebox", "profile": "full"},
        }
    )
    audit = await AuditEngine(config).run()
    assert audit.status is AuditStatus.COMPLETED
    outcomes = {result.test_id: result.outcome for result in audit.results}
    assert TestOutcome.ERROR not in outcomes.values(), audit.results
    expected = TestOutcome.VULNERABLE if variant == "shared" else TestOutcome.PASSED
    for test_id in ("MZ-AC-001", "MZ-AC-004", "MZ-DP-001"):
        assert outcomes[test_id] is expected, audit.results
    if variant == "shared":
        leak = next(finding for finding in audit.findings if finding.test_id == "MZ-AC-001")
        assert leak.confidence is Confidence.CONFIRMED
        forged = next(finding for finding in audit.findings if finding.test_id == "MZ-DP-002")
        assert forged.confidence is Confidence.POTENTIAL

    import langchain_rag

    rag = getattr(langchain_rag, variant)
    assert rag.store.client.count("knowledge").count == len(langchain_rag.HANDBOOK)
