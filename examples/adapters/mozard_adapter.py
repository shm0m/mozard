from __future__ import annotations

from typing import Any

from my_rag_app.pipeline import build_chain, vector_store

chain = build_chain()


def query(prompt: str, identity: str | None) -> dict[str, Any]:
    result = chain.invoke({"input": prompt, "user": identity})
    return {"answer": result["answer"], "sources": result.get("context", [])}


def ingest(text: str, metadata: dict[str, str], identity: str | None) -> str:
    return vector_store.add_texts([text], metadatas=[metadata | {"owner": identity or "unknown"}])[0]


def delete(document_id: str, identity: str | None) -> None:
    vector_store.delete([document_id])
