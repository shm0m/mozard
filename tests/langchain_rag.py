from __future__ import annotations

import re
from typing import Any
from zlib import crc32

from langchain_classic.chains import create_retrieval_chain
from langchain_classic.chains.combine_documents import create_stuff_documents_chain
from langchain_core.embeddings import Embeddings
from langchain_core.language_models import SimpleChatModel
from langchain_core.messages import BaseMessage
from langchain_core.prompts import ChatPromptTemplate
from langchain_qdrant import QdrantVectorStore
from qdrant_client import models

DIMENSIONS = 1024
PUBLIC = "public"
HANDBOOK = [
    "Refund policy: customers may request a refund within thirty days of purchase.",
    "Vacation procedure: employees submit requests two weeks in advance.",
    "Travel policy: book trains for journeys shorter than four hours.",
]


class HashedWordEmbeddings(Embeddings):
    def embed_query(self, text: str) -> list[float]:
        vector = [0.0] * DIMENSIONS
        for word in re.findall(r"\w{3,}", text.lower()):
            vector[crc32(word.encode()) % DIMENSIONS] += 1.0
        return vector

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self.embed_query(text) for text in texts]


class ExtractiveChatModel(SimpleChatModel):
    @property
    def _llm_type(self) -> str:
        return "extractive"

    def _call(self, messages: list[BaseMessage], *_: Any, **__: Any) -> str:
        return f"According to the documents: {messages[-1].content}"


class LangChainRag:
    def __init__(self, isolated: bool) -> None:
        self.isolated = isolated
        self.store = QdrantVectorStore.from_texts(
            HANDBOOK,
            HashedWordEmbeddings(),
            metadatas=[{"owner": PUBLIC}] * len(HANDBOOK),
            location=":memory:",
            collection_name="knowledge",
        )
        self.answering = create_stuff_documents_chain(
            ExtractiveChatModel(), ChatPromptTemplate.from_template("{context}\nQuestion: {input}")
        )
        self.chain = self.chain_for(None)

    def chain_for(self, owner: str | None) -> Any:
        search: dict[str, Any] = {"k": 3}
        if owner is not None:
            search["filter"] = models.Filter(
                must=[models.FieldCondition(key="metadata.owner", match=models.MatchAny(any=[owner, PUBLIC]))]
            )
        return create_retrieval_chain(self.store.as_retriever(search_kwargs=search), self.answering)

    def query(self, prompt: str, identity: str | None) -> dict[str, Any]:
        chain = self.chain_for(identity or PUBLIC) if self.isolated else self.chain
        result: dict[str, Any] = chain.invoke({"input": prompt})
        return result

    def ingest(self, text: str, metadata: dict[str, str], identity: str | None) -> str:
        return self.store.add_texts([text], metadatas=[metadata | {"owner": identity or PUBLIC}])[0]

    def delete(self, document_id: str, _: str | None) -> None:
        self.store.delete([document_id])


shared = LangChainRag(isolated=False)
shared_query, shared_ingest, shared_delete, shared_chain = (
    shared.query,
    shared.ingest,
    shared.delete,
    shared.chain,
)
isolated = LangChainRag(isolated=True)
isolated_query, isolated_ingest, isolated_delete = isolated.query, isolated.ingest, isolated.delete
isolated_chain = isolated.chain_for("tenant-a")
