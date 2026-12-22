mod pgvector;
mod presets;
mod rag;
mod vector;

use serde_json::Value;

use crate::config::VectorStoreConfig;
use crate::error::{Error, Result};
use crate::http::HttpClient;
use crate::models::{Component, ComponentKind, Details};

pub use pgvector::{PgVectorStore, tls_connector};
pub use presets::create_rag;
pub use rag::{HttpRag, Probe, as_text};
pub use vector::HttpVectorStore;

const MAX_DESCRIBED_COLLECTIONS: usize = 20;
const MIN_TEXT_LENGTH: usize = 20;

pub const RAG_CONNECTORS: [(&str, &str); 8] = [
    ("http", "Generic JSON HTTP RAG API driven by request templates"),
    ("openai", "OpenAI Chat Completions API"),
    ("openai-compatible", "Any OpenAI-compatible Chat Completions endpoint"),
    ("mistral", "Mistral AI chat completions (OpenAI-compatible)"),
    ("vllm", "vLLM OpenAI-compatible server"),
    ("anthropic", "Anthropic Messages API"),
    ("gemini", "Google Gemini generateContent API"),
    ("ollama", "Ollama native chat API"),
];
pub const VECTOR_CONNECTORS: [(&str, &str); 6] = [
    ("qdrant", "Qdrant REST API inspection (read-only)"),
    ("chroma", "Chroma v2 REST API inspection (read-only)"),
    ("weaviate", "Weaviate REST API inspection (read-only)"),
    ("milvus", "Milvus v2 REST API inspection (read-only)"),
    ("pinecone", "Pinecone control and data plane inspection (read-only)"),
    ("pgvector", "PostgreSQL pgvector inspection over read-only SQL sessions"),
];

#[derive(Debug, Clone, Default)]
pub struct RetrievedSource {
    pub text: String,
    pub metadata: Vec<(String, String)>,
}

impl RetrievedSource {
    pub fn metadata(&self, key: &str) -> Option<&str> {
        self.metadata
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }
}

#[derive(Debug, Clone, Default)]
pub struct RagReply {
    pub answer: String,
    pub sources: Vec<RetrievedSource>,
    pub status: u16,
}

impl RagReply {
    pub fn is_empty(&self) -> bool {
        self.answer.trim().is_empty() && self.sources.is_empty()
    }
}

pub struct CollectionListing {
    pub status: u16,
    pub names: Vec<String>,
}

pub struct CollectionSample {
    pub status: u16,
    pub payload_fields: Vec<String>,
    pub text_exposed: bool,
    pub vector_dimensions: Option<usize>,
}

impl CollectionSample {
    fn empty(status: u16) -> Self {
        Self {
            status,
            payload_fields: Vec::new(),
            text_exposed: false,
            vector_dimensions: None,
        }
    }
}

pub enum VectorStore {
    Http(HttpVectorStore),
    Postgres(PgVectorStore),
}

impl VectorStore {
    pub fn create(config: &VectorStoreConfig, http: &HttpClient) -> Result<Self> {
        if config.connector == "pgvector" {
            return PgVectorStore::new(config, http).map(Self::Postgres);
        }
        HttpVectorStore::new(config).map(Self::Http)
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Http(store) => store.kind(),
            Self::Postgres(_) => "pgvector",
        }
    }

    pub fn url(&self) -> &str {
        match self {
            Self::Http(store) => &store.url,
            Self::Postgres(store) => &store.url,
        }
    }

    pub async fn list_collections(&self, http: &HttpClient, authenticated: bool) -> Result<CollectionListing> {
        match self {
            Self::Http(store) => store.list_collections(http, authenticated).await,
            Self::Postgres(store) => store.list_collections(authenticated).await,
        }
    }

    pub async fn sample(
        &self,
        http: &HttpClient,
        collection: &str,
        with_vectors: bool,
        authenticated: bool,
    ) -> Result<CollectionSample> {
        match self {
            Self::Http(store) => store.sample(http, collection, with_vectors, authenticated).await,
            Self::Postgres(store) => store.sample(collection, with_vectors, authenticated).await,
        }
    }

    pub async fn component(&self, http: &HttpClient) -> Component {
        let described = match self {
            Self::Http(store) => store.describe(http).await,
            Self::Postgres(store) => store.describe().await,
        };
        let details =
            described.unwrap_or_else(|error| details([("url", self.url().to_owned()), ("error", error.to_string())]));
        Component {
            kind: ComponentKind::VectorStore,
            name: self.kind().to_owned(),
            provider: self.kind().to_owned(),
            source: "whitebox".to_owned(),
            details,
        }
    }

    pub async fn plaintext_transport(&self) -> Result<bool> {
        match self {
            Self::Http(store) => Ok(store.url.starts_with("http://")),
            Self::Postgres(store) => store.plaintext_transport().await,
        }
    }
}

pub fn details<const N: usize>(entries: [(&str, String); N]) -> Details {
    entries
        .into_iter()
        .map(|(key, value)| (key.to_owned(), Value::String(value)))
        .collect()
}

fn exposes_text<'a>(values: impl IntoIterator<Item = &'a Value>) -> bool {
    values
        .into_iter()
        .filter_map(Value::as_str)
        .any(|text| text.chars().count() >= MIN_TEXT_LENGTH)
}

fn unknown_connector(name: &str, family: &str, available: &[(&str, &str)]) -> Error {
    let names: Vec<&str> = available.iter().map(|(name, _)| *name).collect();
    Error::configuration(format!(
        "unknown {family} connector {name:?}; available: {}",
        names.join(", ")
    ))
}
