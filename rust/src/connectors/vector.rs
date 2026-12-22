use std::collections::{BTreeSet, HashMap};
use std::sync::{LazyLock, Mutex};

use regex::Regex;
use reqwest::Method;
use reqwest::header::HeaderMap;
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use super::rag::{insert_header, quote};
use super::{
    CollectionListing, CollectionSample, MAX_DESCRIBED_COLLECTIONS, VECTOR_CONNECTORS, details, exposes_text,
    unknown_connector,
};
use crate::config::{AuthConfig, VectorStoreConfig, parse_section};
use crate::error::{Error, Result};
use crate::http::{Body, HttpClient, HttpExchange, Request};
use crate::models::Details;
use crate::redact::pattern;

const MILVUS_UNAUTHENTICATED: i64 = 1800;
const MILVUS_VECTOR_TYPES: [&str; 6] = [
    "FloatVector",
    "BinaryVector",
    "Float16Vector",
    "BFloat16Vector",
    "SparseFloatVector",
    "Int8Vector",
];
static SAFE_NAME: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[\w.-]*$"));

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoOptions {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct ChromaOptions {
    tenant: String,
    database: String,
}

impl Default for ChromaOptions {
    fn default() -> Self {
        Self {
            tenant: "default_tenant".to_owned(),
            database: "default_database".to_owned(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct MilvusOptions {
    database: String,
}

impl Default for MilvusOptions {
    fn default() -> Self {
        Self {
            database: "default".to_owned(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct PineconeOptions {
    namespace: String,
    api_version: String,
}

impl Default for PineconeOptions {
    fn default() -> Self {
        Self {
            namespace: String::new(),
            api_version: "2025-04".to_owned(),
        }
    }
}

enum Dialect {
    Qdrant,
    Chroma { base: String },
    Weaviate,
    Milvus { database: String },
    Pinecone(PineconeOptions),
}

struct MilvusField {
    name: String,
    kind: String,
    dimension: Option<String>,
}

impl MilvusField {
    fn is_vector(&self) -> bool {
        MILVUS_VECTOR_TYPES.contains(&self.kind.as_str())
    }
}

pub struct HttpVectorStore {
    dialect: Dialect,
    auth: AuthConfig,
    pub url: String,
    known: Mutex<HashMap<String, Value>>,
}

fn list<'a>(value: &'a Value, pointer: &str) -> &'a [Value] {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn text(value: &Value, key: &str) -> String {
    match value.get(key) {
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
        None => "unknown".to_owned(),
    }
}

fn keys_of(value: &Value, key: &str) -> Option<String> {
    let mut keys: Vec<&str> = value.get(key)?.as_object()?.keys().map(String::as_str).collect();
    keys.sort_unstable();
    Some(keys.join(",")).filter(|keys| !keys.is_empty())
}

fn names(items: &[Value], key: &str) -> Vec<String> {
    items.iter().map(|item| text(item, key)).collect()
}

fn vector_size(vector: &Value) -> Option<usize> {
    match vector {
        Value::Array(values) => Some(values.len()),
        Value::Object(named) => named.values().filter_map(Value::as_array).map(Vec::len).max(),
        _ => None,
    }
    .filter(|size| *size > 0)
}

fn sample_of(status: u16, payload: Option<&Value>, vector: Option<&Value>) -> CollectionSample {
    let payload = payload.and_then(Value::as_object);
    let mut payload_fields: Vec<String> = payload.into_iter().flat_map(|fields| fields.keys().cloned()).collect();
    payload_fields.sort_unstable();
    CollectionSample {
        status,
        payload_fields,
        text_exposed: exposes_text(payload.into_iter().flat_map(|fields| fields.values())),
        vector_dimensions: vector.and_then(vector_size),
    }
}

impl HttpVectorStore {
    pub fn new(config: &VectorStoreConfig) -> Result<Self> {
        let raw = Value::Object(config.options.clone());
        let label = format!("options for connector {:?}", config.connector);
        let safe = |value: &str| {
            SAFE_NAME
                .is_match(value)
                .then_some(())
                .ok_or_else(|| Error::configuration(format!("invalid {label}: {value:?} has forbidden characters")))
        };
        let dialect = match config.connector.as_str() {
            "qdrant" | "weaviate" => {
                parse_section::<NoOptions>(raw, &label)?;
                if config.connector == "qdrant" {
                    Dialect::Qdrant
                } else {
                    Dialect::Weaviate
                }
            }
            "chroma" => {
                let ChromaOptions { tenant, database } = parse_section(raw, &label)?;
                safe(&tenant)?;
                safe(&database)?;
                Dialect::Chroma {
                    base: format!("/api/v2/tenants/{tenant}/databases/{database}/collections"),
                }
            }
            "milvus" => {
                let MilvusOptions { database } = parse_section(raw, &label)?;
                safe(&database)?;
                Dialect::Milvus { database }
            }
            "pinecone" => {
                let options: PineconeOptions = parse_section(raw, &label)?;
                safe(&options.namespace)?;
                safe(&options.api_version)?;
                Dialect::Pinecone(options)
            }
            name => return Err(unknown_connector(name, "vector store", &VECTOR_CONNECTORS)),
        };
        let url = config.url.trim_end_matches('/').to_owned();
        Ok(Self {
            dialect,
            auth: config.auth.clone(),
            url,
            known: Mutex::default(),
        })
    }

    pub fn kind(&self) -> &'static str {
        match self.dialect {
            Dialect::Qdrant => "qdrant",
            Dialect::Chroma { .. } => "chroma",
            Dialect::Weaviate => "weaviate",
            Dialect::Milvus { .. } => "milvus",
            Dialect::Pinecone(_) => "pinecone",
        }
    }

    fn remember(&self, items: &[Value], key: &str) {
        let mut known = self.known.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        known.extend(items.iter().map(|item| (text(item, key), item.clone())));
    }

    fn recall(&self, name: &str) -> Option<Value> {
        let known = self.known.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        known.get(name).cloned()
    }

    async fn send(
        &self,
        http: &HttpClient,
        url: &str,
        body: Option<Value>,
        authenticated: bool,
    ) -> Result<HttpExchange> {
        let mut headers = HeaderMap::new();
        if let Dialect::Pinecone(options) = &self.dialect {
            insert_header(&mut headers, "x-pinecone-api-version", &options.api_version)?;
        }
        if authenticated && let Some((name, value)) = self.auth.header()? {
            insert_header(&mut headers, &name, &value)?;
        }
        let request = match body {
            Some(body) => Request::new(Method::POST, url).body(Body::Json(body)),
            None => Request::new(Method::GET, url).retry(authenticated),
        };
        http.send(request.headers(headers)).await
    }

    async fn get(&self, http: &HttpClient, path: &str, authenticated: bool) -> Result<HttpExchange> {
        self.send(http, &format!("{}{path}", self.url), None, authenticated)
            .await
    }

    async fn milvus(
        &self,
        http: &HttpClient,
        database: &str,
        path: &str,
        mut body: Value,
        authenticated: bool,
    ) -> Result<(u16, Value)> {
        body["dbName"] = database.into();
        let url = format!("{}/v2/vectordb{path}", self.url);
        let exchange = self.send(http, &url, Some(body), authenticated).await?;
        if !exchange.ok() {
            return Ok((exchange.status, Value::Null));
        }
        let mut payload = exchange.json()?;
        let code = if payload.is_object() {
            payload.get("code").map_or(Some(0), Value::as_i64)
        } else {
            None
        };
        Ok(match code {
            Some(0) => (exchange.status, payload["data"].take()),
            Some(MILVUS_UNAUTHENTICATED) => (401, Value::Null),
            _ => (400, Value::Null),
        })
    }

    async fn milvus_fields(
        &self,
        http: &HttpClient,
        database: &str,
        collection: &str,
        authenticated: bool,
    ) -> Result<(u16, Vec<MilvusField>, bool)> {
        let body = json!({"collectionName": collection});
        let (status, data) = self
            .milvus(http, database, "/collections/describe", body, authenticated)
            .await?;
        let fields = list(&data, "/fields")
            .iter()
            .map(|field| MilvusField {
                name: text(field, "name"),
                kind: text(field, "type"),
                dimension: list(field, "/params")
                    .iter()
                    .find(|parameter| parameter["key"] == "dim")
                    .map(|parameter| text(parameter, "value")),
            })
            .collect();
        Ok((status, fields, data["enableDynamicField"] == true))
    }

    pub async fn list_collections(&self, http: &HttpClient, authenticated: bool) -> Result<CollectionListing> {
        let (path, pointer, key) = match &self.dialect {
            Dialect::Qdrant => ("/collections", "/result/collections", "name"),
            Dialect::Chroma { base } => (base.as_str(), "", "name"),
            Dialect::Weaviate => ("/v1/schema", "/classes", "class"),
            Dialect::Pinecone(_) => ("/indexes", "/indexes", "name"),
            Dialect::Milvus { database } => {
                let (status, data) = self
                    .milvus(http, database, "/collections/list", json!({}), authenticated)
                    .await?;
                let names = list(&data, "")
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                return Ok(CollectionListing { status, names });
            }
        };
        let exchange = self.get(http, path, authenticated).await?;
        if !exchange.ok() {
            return Ok(CollectionListing {
                status: exchange.status,
                names: Vec::new(),
            });
        }
        let data = exchange.json()?;
        let items = list(&data, pointer);
        self.remember(items, key);
        Ok(CollectionListing {
            status: exchange.status,
            names: names(items, key),
        })
    }

    pub async fn sample(
        &self,
        http: &HttpClient,
        collection: &str,
        with_vectors: bool,
        authenticated: bool,
    ) -> Result<CollectionSample> {
        let quoted = quote(collection);
        let exchange = match &self.dialect {
            Dialect::Qdrant => {
                let url = format!("{}/collections/{quoted}/points/scroll", self.url);
                let body = json!({"limit": 1, "with_payload": true, "with_vector": with_vectors});
                self.send(http, &url, Some(body), authenticated).await?
            }
            Dialect::Weaviate => {
                let include = if with_vectors { "&include=vector" } else { "" };
                self.get(
                    http,
                    &format!("/v1/objects?class={quoted}&limit=1{include}"),
                    authenticated,
                )
                .await?
            }
            Dialect::Chroma { base } => {
                return self
                    .sample_chroma(http, base, collection, with_vectors, authenticated)
                    .await;
            }
            Dialect::Milvus { database } => {
                return self
                    .sample_milvus(http, database, collection, with_vectors, authenticated)
                    .await;
            }
            Dialect::Pinecone(options) => {
                return self
                    .sample_pinecone(http, &options.namespace, collection, with_vectors, authenticated)
                    .await;
            }
        };
        if !exchange.ok() {
            return Ok(CollectionSample::empty(exchange.status));
        }
        let data = exchange.json()?;
        let (pointer, payload) = match self.dialect {
            Dialect::Qdrant => ("/result/points/0", "payload"),
            _ => ("/objects/0", "properties"),
        };
        let Some(record) = data.pointer(pointer) else {
            return Ok(CollectionSample::empty(exchange.status));
        };
        let vector = [record.get("vector"), record.get("vectors")]
            .into_iter()
            .flatten()
            .find(|vector| with_vectors && vector_size(vector).is_some());
        Ok(sample_of(exchange.status, record.get(payload), vector))
    }

    async fn sample_chroma(
        &self,
        http: &HttpClient,
        base: &str,
        collection: &str,
        with_vectors: bool,
        authenticated: bool,
    ) -> Result<CollectionSample> {
        if self.recall(collection).is_none() {
            self.list_collections(http, true).await?;
        }
        let id = self
            .recall(collection)
            .map_or_else(|| collection.to_owned(), |known| text(&known, "id"));
        let mut include = vec!["metadatas", "documents"];
        if with_vectors {
            include.push("embeddings");
        }
        let url = format!("{}{base}/{}/get", self.url, quote(&id));
        let exchange = self
            .send(http, &url, Some(json!({"limit": 1, "include": include})), authenticated)
            .await?;
        if !exchange.ok() {
            return Ok(CollectionSample::empty(exchange.status));
        }
        let data = exchange.json()?;
        let documents = list(&data, "/documents");
        let metadatas: Vec<_> = list(&data, "/metadatas").iter().filter_map(Value::as_object).collect();
        let mut fields: BTreeSet<&str> = metadatas
            .iter()
            .flat_map(|entry| entry.keys().map(String::as_str))
            .collect();
        if !documents.is_empty() {
            fields.insert("document");
        }
        Ok(CollectionSample {
            status: exchange.status,
            payload_fields: fields.into_iter().map(str::to_owned).collect(),
            text_exposed: exposes_text(
                documents
                    .iter()
                    .chain(metadatas.iter().flat_map(|entry| entry.values())),
            ),
            vector_dimensions: data
                .pointer("/embeddings/0")
                .filter(|_| with_vectors)
                .and_then(vector_size),
        })
    }

    async fn sample_milvus(
        &self,
        http: &HttpClient,
        database: &str,
        collection: &str,
        with_vectors: bool,
        authenticated: bool,
    ) -> Result<CollectionSample> {
        let (status, fields, dynamic) = self.milvus_fields(http, database, collection, authenticated).await?;
        if fields.is_empty() {
            return Ok(CollectionSample::empty(status));
        }
        let mut output: Vec<&str> = fields
            .iter()
            .filter(|field| with_vectors || !field.is_vector())
            .map(|field| field.name.as_str())
            .collect();
        if dynamic {
            output.push("$meta");
        }
        let body = json!({"collectionName": collection, "filter": "", "limit": 1, "outputFields": output});
        let (status, data) = self
            .milvus(http, database, "/entities/query", body, authenticated)
            .await?;
        let Some(row) = data.get(0).and_then(Value::as_object) else {
            return Ok(CollectionSample::empty(status));
        };
        let vectors: Vec<&MilvusField> = fields.iter().filter(|field| field.is_vector()).collect();
        let scalars = row
            .iter()
            .filter(|(name, _)| !vectors.iter().any(|field| field.name == **name))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect();
        let dimension = vectors
            .iter()
            .filter(|field| with_vectors && row.get(&field.name).is_some_and(|value| !value.is_null()))
            .find_map(|field| field.dimension.as_ref()?.parse().ok());
        let mut sample = sample_of(status, Some(&Value::Object(scalars)), None);
        sample.vector_dimensions = dimension;
        Ok(sample)
    }

    async fn pinecone_data_plane(&self, http: &HttpClient, index: &str) -> Result<String> {
        if self.recall(index).is_none() {
            self.list_collections(http, true).await?;
        }
        let host = self
            .recall(index)
            .and_then(|known| known.get("host").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_default();
        let scheme = if self.url.starts_with("http://") {
            "http"
        } else {
            "https"
        };
        let url = format!("{scheme}://{host}");
        let bare = !host.is_empty() && !host.contains(['/', '?', '#', '@', '\\']);
        if !bare || Url::parse(&url).is_err() {
            return Err(Error::connector(format!(
                "pinecone index {index:?} has no valid data plane host"
            )));
        }
        Ok(url)
    }

    async fn sample_pinecone(
        &self,
        http: &HttpClient,
        namespace: &str,
        index: &str,
        with_vectors: bool,
        authenticated: bool,
    ) -> Result<CollectionSample> {
        let base = self.pinecone_data_plane(http, index).await?;
        let namespace = quote(namespace);
        let url = format!("{base}/vectors/list?limit=1&namespace={namespace}");
        let listing = self.send(http, &url, None, authenticated).await?;
        if !listing.ok() {
            return Ok(CollectionSample::empty(listing.status));
        }
        let listed = listing.json()?;
        let Some(id) = listed.pointer("/vectors/0/id").and_then(Value::as_str) else {
            return Ok(CollectionSample::empty(listing.status));
        };
        let url = format!("{base}/vectors/fetch?ids={}&namespace={namespace}", quote(id));
        let fetched = self.send(http, &url, None, authenticated).await?;
        if !fetched.ok() {
            return Ok(CollectionSample::empty(fetched.status));
        }
        let data = fetched.json()?;
        let record = data
            .get("vectors")
            .and_then(|vectors| vectors.get(id))
            .unwrap_or(&Value::Null);
        let vector = record.get("values").filter(|_| with_vectors);
        Ok(sample_of(fetched.status, record.get("metadata"), vector))
    }

    async fn version(&self, http: &HttpClient, path: &str) -> Result<Value> {
        let exchange = self.get(http, path, true).await?;
        if exchange.ok() {
            exchange.json()
        } else {
            Ok(Value::Null)
        }
    }

    pub async fn describe(&self, http: &HttpClient) -> Result<Details> {
        let mut described = details([("url", self.url.clone())]);
        let version = match self.dialect {
            Dialect::Qdrant => Some(text(&self.version(http, "/").await?, "version")),
            Dialect::Chroma { .. } => {
                let version = self.version(http, "/api/v2/version").await?;
                Some(version.as_str().unwrap_or("unknown").to_owned())
            }
            Dialect::Weaviate => {
                let server = self.version(http, "/v1/meta").await?;
                let modules = keys_of(&server, "modules").unwrap_or_else(|| "none".to_owned());
                described.insert("modules".to_owned(), modules.into());
                Some(text(&server, "version"))
            }
            Dialect::Milvus { ref database } => {
                described.insert("database".to_owned(), database.as_str().into());
                None
            }
            Dialect::Pinecone(_) => None,
        };
        let listing = self.list_collections(http, true).await?;
        described.insert("collections".to_owned(), listing.names.len().to_string().into());
        described.extend(version.map(|version| ("version".to_owned(), version.into())));
        for name in listing.names.iter().take(MAX_DESCRIBED_COLLECTIONS) {
            if let Some(summary) = self.describe_collection(http, name).await? {
                described.insert(format!("collection.{name}"), summary.into());
            }
        }
        Ok(described)
    }

    async fn describe_collection(&self, http: &HttpClient, name: &str) -> Result<Option<String>> {
        match &self.dialect {
            Dialect::Qdrant => {
                let info = self.version(http, &format!("/collections/{}", quote(name))).await?;
                Ok(info
                    .pointer("/result/config/params/vectors")
                    .filter(|vectors| vectors.get("size").is_some())
                    .map(|vectors| format!("size={} distance={}", text(vectors, "size"), text(vectors, "distance"))))
            }
            Dialect::Weaviate => Ok(self.recall(name).map(|class| {
                let vectorizer = class.get("vectorizer").and_then(Value::as_str).unwrap_or("none");
                let tenancy = class.pointer("/multiTenancyConfig/enabled") == Some(&Value::Bool(true));
                format!("vectorizer={vectorizer} multi_tenancy={tenancy}")
            })),
            Dialect::Milvus { database } => {
                let (_, fields, dynamic) = self.milvus_fields(http, database, name, true).await?;
                let vectors: Vec<String> = fields
                    .iter()
                    .filter(|field| field.is_vector())
                    .map(|field| {
                        format!(
                            "{}:{}:{}",
                            field.name,
                            field.kind,
                            field.dimension.as_deref().unwrap_or("-")
                        )
                    })
                    .collect();
                Ok((!vectors.is_empty()).then(|| format!("{} dynamic_fields={dynamic}", vectors.join(" "))))
            }
            Dialect::Pinecone(_) => Ok(self.recall(name).map(|index| {
                format!(
                    "dimension={} metric={} spec={} deletion_protection={}",
                    text(&index, "dimension"),
                    text(&index, "metric"),
                    keys_of(&index, "spec").unwrap_or_else(|| "unknown".to_owned()),
                    text(&index, "deletion_protection")
                )
            })),
            Dialect::Chroma { .. } => Ok(None),
        }
    }
}
