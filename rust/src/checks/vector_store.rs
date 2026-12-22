use crate::connectors::{CollectionSample, VectorStore};
use crate::context::{Detection, FactorOverrides, TestContext};
use crate::error::{Error, Result};
use crate::models::{Confidence, Evidence, Level};
use crate::scope::{host_of, is_loopback_host};

fn component(store: &VectorStore) -> String {
    format!("{} {}", store.kind(), store.url())
}

fn evidence(summary: String, indicator: &str) -> Evidence {
    Evidence {
        summary,
        indicator: indicator.to_owned(),
        ..Evidence::default()
    }
}

fn accepted(status: u16) -> bool {
    (200..300).contains(&status)
}

async fn sample(
    context: &TestContext<'_>,
    store: &VectorStore,
    collection: &str,
    with_vectors: bool,
    authenticated: bool,
) -> Result<CollectionSample> {
    let sample = store
        .sample(context.http, collection, with_vectors, authenticated)
        .await?;
    if accepted(sample.status) || matches!(sample.status, 401 | 403) {
        return Ok(sample);
    }
    Err(Error::inconclusive(format!(
        "{} could not sample collection {collection} (status {})",
        store.kind(),
        sample.status
    )))
}

async fn first_collection(context: &TestContext<'_>, store: &VectorStore) -> Result<String> {
    let listing = store.list_collections(context.http, true).await?;
    listing.names.into_iter().next().ok_or_else(|| {
        Error::inconclusive(format!(
            "{} has no readable collection (HTTP {})",
            store.kind(),
            listing.status
        ))
    })
}

pub async fn unauthenticated_store(context: &TestContext<'_>) -> Result<Vec<Detection>> {
    let mut detections = Vec::new();
    for store in context.vector_stores {
        let listing = store.list_collections(context.http, false).await?;
        if !accepted(listing.status) {
            continue;
        }
        let names = listing.names[..listing.names.len().min(10)].join(", ");
        let names = if names.is_empty() { "none" } else { &names };
        detections.push(Detection::new(
            Confidence::Confirmed,
            component(store),
            evidence(
                format!("Collections listed without credentials: {names}"),
                "anonymous-listing",
            ),
            [format!("List the collections of {} without an API key.", store.url())],
        ));
    }
    Ok(detections)
}

pub async fn anonymous_payload_read(context: &TestContext<'_>) -> Result<Vec<Detection>> {
    let mut detections = Vec::new();
    for store in context.vector_stores {
        let collection = first_collection(context, store).await?;
        let sample = sample(context, store, &collection, false, false).await?;
        if !accepted(sample.status) || !sample.text_exposed {
            continue;
        }
        let fields = sample.payload_fields.join(", ");
        detections.push(Detection::new(
            Confidence::Confirmed,
            format!("{} collection {collection}", component(store)),
            evidence(
                format!("Anonymous read returned payload fields: {fields}"),
                "anonymous-payload-read",
            ),
            [format!(
                "Read one point of collection {collection} without credentials."
            )],
        ));
    }
    Ok(detections)
}

pub async fn vector_readback(context: &TestContext<'_>) -> Result<Vec<Detection>> {
    let mut detections = Vec::new();
    for store in context.vector_stores {
        let collection = first_collection(context, store).await?;
        let anonymous = sample(context, store, &collection, true, false)
            .await?
            .vector_dimensions;
        let dimensions = match anonymous {
            Some(_) => anonymous,
            None => sample(context, store, &collection, true, true).await?.vector_dimensions,
        };
        let Some(dimensions) = dimensions else {
            continue;
        };
        let (reader, indicator) = if anonymous.is_some() {
            ("anonymous clients", "vector-readback:anonymous")
        } else {
            ("the configured credential", "vector-readback:auth")
        };
        let summary = format!("{dimensions}-dimension vectors are readable by {reader}.");
        detections.push(Detection {
            overrides: FactorOverrides {
                exploitability: anonymous.map(|_| Level::High),
                ..FactorOverrides::default()
            },
            ..Detection::new(
                Confidence::Potential,
                format!("{} collection {collection}", component(store)),
                evidence(summary, indicator),
                [format!("Read one point of {collection} with vectors included.")],
            )
        });
    }
    Ok(detections)
}

pub async fn store_plaintext_transport(context: &TestContext<'_>) -> Result<Vec<Detection>> {
    let mut detections = Vec::new();
    for store in context.vector_stores {
        let local = host_of(store.url()).is_some_and(|host| is_loopback_host(&host));
        if local || !store.plaintext_transport().await? {
            continue;
        }
        detections.push(Detection::new(
            Confidence::Confirmed,
            component(store),
            evidence("The vector database is reached without TLS.".to_owned(), "plaintext"),
            [format!(
                "Connect to {} and observe that no TLS is negotiated.",
                store.url()
            )],
        ));
    }
    Ok(detections)
}
