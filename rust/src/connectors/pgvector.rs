use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use percent_encoding::percent_decode_str;
use regex::Regex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::Deserialize;
use serde_json::Value;
use tokio_postgres::{Client, SimpleQueryMessage, config::SslMode};
use tokio_postgres_rustls::MakeRustlsConnect;
use url::Url;

use super::{CollectionListing, CollectionSample, MAX_DESCRIBED_COLLECTIONS, details, exposes_text};
use crate::config::{AuthConfig, AuthType, VectorStoreConfig, parse_section};
use crate::error::{Error, Result};
use crate::http::HttpClient;
use crate::models::Details;
use crate::redact::{pattern, redact};
use crate::scope::{POSTGRES_SCHEMES, ScopeGuard};

const VECTOR_TYPES: [&str; 3] = ["vector", "halfvec", "sparsevec"];
const TEXT_TYPES: [&str; 6] = ["text", "varchar", "bpchar", "name", "citext", "xml"];
const AUTH_SQLSTATES: [&str; 2] = ["28000", "28P01"];
const DENIED_SQLSTATE: &str = "42501";
const TABLES_QUERY: &str = "
SELECT c.oid, n.nspname, c.relname, a.attname, t.typname, format_type(a.atttypid, a.atttypmod)
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
JOIN pg_type t ON t.oid = a.atttypid
WHERE c.relkind IN ('r', 'p', 'm', 'v')
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND EXISTS (
    SELECT 1 FROM pg_attribute v JOIN pg_type vt ON vt.oid = v.atttypid
    WHERE v.attrelid = c.oid AND v.attnum > 0 AND NOT v.attisdropped AND vt.typname = ANY($1)
  )
ORDER BY n.nspname, c.relname, a.attnum
";
const TABLE_SECURITY_QUERY: &str = "
SELECT c.oid, c.relrowsecurity, coalesce(string_agg(DISTINCT am.amname, ',' ORDER BY am.amname), '')
FROM pg_class c
LEFT JOIN pg_index i ON i.indrelid = c.oid
LEFT JOIN pg_class ic ON ic.oid = i.indexrelid
LEFT JOIN pg_am am ON am.oid = ic.relam
WHERE c.oid = ANY($1)
GROUP BY c.oid, c.relrowsecurity
";
static ROLE_NAME: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[A-Za-z_][\w$-]{0,62}$"));
static DECLARED_DIMENSION: LazyLock<Regex> = LazyLock::new(|| pattern(r"\((\d+)\)"));

#[derive(Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum PgSslMode {
    Disable,
    #[default]
    Prefer,
    Require,
    VerifyFull,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PgVectorOptions {
    user: String,
    #[serde(default)]
    sslmode: PgSslMode,
}

struct PgColumn {
    name: String,
    type_name: String,
    declared_type: String,
}

impl PgColumn {
    fn is_vector(&self) -> bool {
        VECTOR_TYPES.contains(&self.type_name.as_str())
    }

    fn dimension(&self, value: &str) -> Option<usize> {
        if let Some(declared) = DECLARED_DIMENSION.captures(&self.declared_type) {
            return declared[1].parse().ok();
        }
        if self.type_name == "sparsevec" {
            return value.rsplit('/').next()?.parse().ok();
        }
        let values = value.trim_matches(['[', ']']);
        (!values.is_empty()).then(|| values.split(',').count())
    }

    fn exposes_text(&self, value: &str) -> bool {
        if TEXT_TYPES.contains(&self.type_name.as_str()) {
            return exposes_text([&Value::from(value)]);
        }
        if !matches!(self.type_name.as_str(), "json" | "jsonb") {
            return false;
        }
        match serde_json::from_str(value) {
            Ok(Value::Object(entries)) => exposes_text(entries.values()),
            Ok(other) => exposes_text([&other]),
            Err(_) => false,
        }
    }
}

struct PgTable {
    oid: u32,
    schema: String,
    name: String,
    columns: Vec<PgColumn>,
}

impl PgTable {
    fn qualified_name(&self) -> String {
        format!("{}.{}", self.schema, self.name)
    }
}

enum PgFailure {
    Denied(u16),
    Failed(Error),
}

impl PgFailure {
    fn into_status(self) -> Result<u16> {
        match self {
            Self::Denied(status) => Ok(status),
            Self::Failed(error) => Err(error),
        }
    }
}

impl From<PgFailure> for Error {
    fn from(failure: PgFailure) -> Self {
        match failure {
            PgFailure::Denied(status) => Self::connector(format!("pgvector access denied (status {status})")),
            PgFailure::Failed(error) => error,
        }
    }
}

type PgResult<T> = std::result::Result<T, PgFailure>;

fn failure(action: &str, error: &tokio_postgres::Error) -> PgFailure {
    let code = error.code().map_or("", |state| state.code());
    let cause = error.source().map(ToString::to_string).unwrap_or_default();
    if AUTH_SQLSTATES.contains(&code) || cause.contains("password missing") {
        return PgFailure::Denied(401);
    }
    if code == DENIED_SQLSTATE {
        return PgFailure::Denied(403);
    }
    PgFailure::Failed(Error::connector(format!(
        "pgvector {action} failed: {}",
        redact(&format!("{error} {cause}"))
    )))
}

#[derive(Debug)]
struct EncryptOnly(Arc<CryptoProvider>);

impl ServerCertVerifier for EncryptOnly {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn tls_connector(verify: bool) -> Result<MakeRustlsConnect> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| Error::configuration(format!("cannot start TLS: {error}")))?;
    let config = if verify {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(EncryptOnly(provider)))
            .with_no_client_auth()
    };
    Ok(MakeRustlsConnect::new(config))
}

fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub struct PgVectorStore {
    auth: AuthConfig,
    guard: Arc<ScopeGuard>,
    timeout: Duration,
    pub url: String,
    host: String,
    port: u16,
    database: String,
    options: PgVectorOptions,
}

impl PgVectorStore {
    pub fn new(config: &VectorStoreConfig, http: &HttpClient) -> Result<Self> {
        if !matches!(config.auth.kind, AuthType::None | AuthType::Password) {
            return Err(Error::configuration(
                "the pgvector connector supports auth type none or password",
            ));
        }
        let url = config.url.trim_end_matches('/').to_owned();
        let (host, port) = http.guard.check_syntax(&url, &POSTGRES_SCHEMES)?;
        let parsed = Url::parse(&url).map_err(|error| Error::scope(format!("invalid URL {url:?}: {error}")))?;
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(Error::configuration(
                "pgvector URLs must not carry query parameters; use options instead",
            ));
        }
        let path = percent_decode_str(parsed.path().trim_start_matches('/')).decode_utf8_lossy();
        let database = if path.is_empty() {
            "postgres".to_owned()
        } else {
            path.into_owned()
        };
        let options: PgVectorOptions = parse_section(
            Value::Object(config.options.clone()),
            "options for connector \"pgvector\"",
        )?;
        if !ROLE_NAME.is_match(&options.user) {
            return Err(Error::configuration(
                "invalid options for connector \"pgvector\": user is not a valid role name",
            ));
        }
        Ok(Self {
            auth: config.auth.clone(),
            guard: Arc::clone(&http.guard),
            timeout: Duration::from_secs_f64(http.limits.timeout_seconds),
            url,
            host,
            port,
            database,
            options,
        })
    }

    async fn connect(&self, authenticated: bool) -> PgResult<Client> {
        let addresses = self
            .guard
            .check(&self.url, &POSTGRES_SCHEMES)
            .await
            .map_err(PgFailure::Failed)?;
        let mut config = tokio_postgres::Config::new();
        config
            .host(&self.host)
            .hostaddr(addresses[0])
            .port(self.port)
            .dbname(&self.database)
            .user(&self.options.user)
            .application_name("mozard")
            .connect_timeout(self.timeout)
            .options(format!(
                "-c default_transaction_read_only=on -c statement_timeout={}",
                self.timeout.as_millis()
            ))
            .ssl_mode(match self.options.sslmode {
                PgSslMode::Disable => SslMode::Disable,
                PgSslMode::Prefer => SslMode::Prefer,
                PgSslMode::Require | PgSslMode::VerifyFull => SslMode::Require,
            });
        if authenticated && let Some(password) = self.auth.secret().map_err(PgFailure::Failed)? {
            config.password(password);
        }
        let tls = tls_connector(self.options.sslmode == PgSslMode::VerifyFull).map_err(PgFailure::Failed)?;
        let connected = tokio::time::timeout(self.timeout, config.connect(tls))
            .await
            .map_err(|_| {
                PgFailure::Failed(Error::connector(format!(
                    "pgvector connection to {}:{} timed out",
                    self.host, self.port
                )))
            })?;
        let (client, connection) = connected.map_err(|error| failure("connection", &error))?;
        tokio::spawn(connection);
        Ok(client)
    }

    async fn load_tables(&self, client: &Client) -> PgResult<Vec<PgTable>> {
        let rows = client
            .query(TABLES_QUERY, &[&VECTOR_TYPES.as_slice()])
            .await
            .map_err(|error| failure("query", &error))?;
        let mut tables: Vec<PgTable> = Vec::new();
        for row in rows {
            let column = PgColumn {
                name: row.get(3),
                type_name: row.get(4),
                declared_type: row.get(5),
            };
            let oid = row.get(0);
            match tables.last_mut() {
                Some(table) if table.oid == oid => table.columns.push(column),
                _ => tables.push(PgTable {
                    oid,
                    schema: row.get(1),
                    name: row.get(2),
                    columns: vec![column],
                }),
            }
        }
        Ok(tables)
    }

    async fn tables(&self, authenticated: bool) -> PgResult<(Client, Vec<PgTable>)> {
        let client = self.connect(authenticated).await?;
        let tables = self.load_tables(&client).await?;
        Ok((client, tables))
    }

    pub async fn list_collections(&self, authenticated: bool) -> Result<CollectionListing> {
        Ok(match self.tables(authenticated).await {
            Ok((_, tables)) => CollectionListing {
                status: 200,
                names: tables.iter().map(PgTable::qualified_name).collect(),
            },
            Err(failure) => CollectionListing {
                status: failure.into_status()?,
                names: Vec::new(),
            },
        })
    }

    pub async fn sample(&self, collection: &str, with_vectors: bool, authenticated: bool) -> Result<CollectionSample> {
        match self.read_sample(collection, with_vectors, authenticated).await {
            Ok(sample) => Ok(sample),
            Err(failure) => failure.into_status().map(CollectionSample::empty),
        }
    }

    async fn read_sample(
        &self,
        collection: &str,
        with_vectors: bool,
        authenticated: bool,
    ) -> PgResult<CollectionSample> {
        let (client, tables) = self.tables(authenticated).await?;
        let table = tables
            .iter()
            .find(|table| table.qualified_name() == collection)
            .ok_or_else(|| PgFailure::Failed(Error::connector(format!("pgvector table {collection:?} not found"))))?;
        let columns: Vec<&PgColumn> = table
            .columns
            .iter()
            .filter(|column| with_vectors || !column.is_vector())
            .collect();
        let selected: Vec<String> = columns.iter().map(|column| quote_identifier(&column.name)).collect();
        let query = format!(
            "SELECT {} FROM {}.{} LIMIT 1",
            selected.join(", "),
            quote_identifier(&table.schema),
            quote_identifier(&table.name)
        );
        let messages = client
            .simple_query(&query)
            .await
            .map_err(|error| failure("query", &error))?;
        let mut sample = CollectionSample::empty(200);
        let Some(row) = messages.iter().find_map(|message| match message {
            SimpleQueryMessage::Row(row) => Some(row),
            _ => None,
        }) else {
            return Ok(sample);
        };
        for (index, column) in columns.iter().enumerate() {
            let value = row.get(index);
            if !column.is_vector() {
                sample.payload_fields.push(column.name.clone());
                sample.text_exposed |= value.is_some_and(|value| column.exposes_text(value));
            } else if sample.vector_dimensions.is_none() {
                sample.vector_dimensions = value.and_then(|value| column.dimension(value));
            }
        }
        sample.payload_fields.sort_unstable();
        Ok(sample)
    }

    pub async fn describe(&self) -> Result<Details> {
        self.read_description().await.map_err(Error::from)
    }

    async fn read_description(&self) -> PgResult<Details> {
        let (client, tables) = self.tables(true).await?;
        let failed = |error: tokio_postgres::Error| failure("query", &error);
        let server = client
            .query_one(
                "SELECT current_setting('server_version'),
                    (SELECT extversion FROM pg_extension WHERE extname = 'vector'),
                    (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)",
                &[],
            )
            .await
            .map_err(failed)?;
        let tls = in_tls(&client).await?;
        let described = &tables[..tables.len().min(MAX_DESCRIBED_COLLECTIONS)];
        let oids: Vec<u32> = described.iter().map(|table| table.oid).collect();
        let security: BTreeMap<u32, (bool, String)> = client
            .query(TABLE_SECURITY_QUERY, &[&oids])
            .await
            .map_err(failed)?
            .iter()
            .map(|row| (row.get(0), (row.get(1), row.get(2))))
            .collect();
        let mut description = details([
            ("version", server.get(0)),
            ("url", self.url.clone()),
            (
                "extension",
                server
                    .get::<_, Option<String>>(1)
                    .unwrap_or_else(|| "missing".to_owned()),
            ),
            ("tls", tls.to_string()),
            ("role", self.options.user.clone()),
            (
                "role.superuser",
                server.get::<_, Option<bool>>(2).unwrap_or(false).to_string(),
            ),
            ("collections", tables.len().to_string()),
        ]);
        for table in described {
            let vectors: Vec<String> = table
                .columns
                .iter()
                .filter(|column| column.is_vector())
                .map(|column| format!("{}:{}", column.name, column.declared_type))
                .collect();
            let (rls, methods) = security
                .get(&table.oid)
                .map_or((false, ""), |(rls, methods)| (*rls, methods));
            let methods = if methods.is_empty() { "none" } else { methods };
            description.insert(
                format!("collection.{}", table.qualified_name()),
                format!("{} rls={rls} indexes={methods}", vectors.join(" ")).into(),
            );
        }
        Ok(description)
    }

    pub async fn plaintext_transport(&self) -> Result<bool> {
        let client = self.connect(true).await?;
        Ok(!in_tls(&client).await?)
    }
}

async fn in_tls(client: &Client) -> PgResult<bool> {
    client
        .query_one("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()", &[])
        .await
        .map(|row| row.get(0))
        .map_err(|error| failure("query", &error))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn column(type_name: &str, declared_type: &str) -> PgColumn {
        PgColumn {
            name: "c".to_owned(),
            type_name: type_name.to_owned(),
            declared_type: declared_type.to_owned(),
        }
    }

    #[test]
    fn dimensions_come_from_the_declaration_or_the_value() {
        assert_eq!(column("vector", "vector(384)").dimension("[1,2]"), Some(384));
        assert_eq!(column("vector", "vector").dimension("[1,2,3]"), Some(3));
        assert_eq!(column("sparsevec", "sparsevec").dimension("{1:0.5}/1000"), Some(1000));
        assert_eq!(column("vector", "vector").dimension("[]"), None);
    }

    #[test]
    fn only_textual_columns_expose_text() {
        let long = "2026-01-01 00:00:00.000000+00";
        assert!(column("text", "text").exposes_text(long));
        assert!(!column("timestamptz", "timestamptz").exposes_text(long));
        assert!(column("jsonb", "jsonb").exposes_text(r#"{"body": "a long confidential paragraph"}"#));
        assert!(!column("jsonb", "jsonb").exposes_text(r#"{"page": 12}"#));
    }

    #[test]
    fn identifiers_are_quoted() {
        assert_eq!(quote_identifier(r#"a"; DROP TABLE x"#), r#""a""; DROP TABLE x""#);
    }
}
