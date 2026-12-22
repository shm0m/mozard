use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use rusqlite::types::{ToSqlOutput, Value as SqliteValue};
use tokio_postgres::types::ToSql as PgToSql;

use crate::connectors::tls_connector;
use crate::error::{Error, ErrorKind, Result};
use crate::models::{Audit, AuditStatus, utc_now};
use crate::report::HistoryPoint;

const HISTORY_POINTS: usize = 10;
const SAVE: &str = "INSERT INTO audits (id, target_name, status, created_at, score, finding_count, document)
    VALUES ($1, $2, $3, $4, $5, $6, $7)
    ON CONFLICT (id) DO UPDATE SET target_name = excluded.target_name, status = excluded.status,
        created_at = excluded.created_at, score = excluded.score, finding_count = excluded.finding_count,
        document = excluded.document";

fn schema(timestamp: &str) -> String {
    format!(
        "CREATE TABLE IF NOT EXISTS audits (
            id VARCHAR(32) NOT NULL PRIMARY KEY,
            target_name VARCHAR(128) NOT NULL,
            status VARCHAR(16) NOT NULL,
            created_at {timestamp} NOT NULL,
            score INTEGER,
            finding_count INTEGER NOT NULL,
            document TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_audits_target_name ON audits (target_name);
        CREATE INDEX IF NOT EXISTS ix_audits_status ON audits (status);
        CREATE INDEX IF NOT EXISTS ix_audits_created_at ON audits (created_at);"
    )
}

enum Parameter {
    Text(String),
    Time(DateTime<Utc>),
    Integer(Option<i32>),
}

impl From<&str> for Parameter {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

impl Parameter {
    fn as_postgres(&self) -> &(dyn PgToSql + Sync) {
        match self {
            Self::Text(text) => text,
            Self::Time(time) => time,
            Self::Integer(number) => number,
        }
    }
}

impl rusqlite::ToSql for Parameter {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Owned(match self {
            Self::Text(text) => SqliteValue::Text(text.clone()),
            Self::Time(time) => SqliteValue::Text(time.format("%Y-%m-%d %H:%M:%S%.6f").to_string()),
            Self::Integer(number) => number.map_or(SqliteValue::Null, |number| SqliteValue::Integer(number.into())),
        }))
    }
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::new(ErrorKind::Storage, format!("audit database error: {error}"))
}

#[derive(Clone)]
pub enum History {
    Sqlite(Arc<Mutex<rusqlite::Connection>>),
    Postgres(Arc<tokio_postgres::Config>),
}

impl History {
    pub async fn open(url: &str) -> Result<Self> {
        let history = if let Some(path) = url.strip_prefix("sqlite://") {
            let path = path.strip_prefix('/').unwrap_or(path);
            let connection = if path.is_empty() || path == ":memory:" {
                rusqlite::Connection::open_in_memory()
            } else {
                rusqlite::Connection::open(Path::new(path))
            };
            let connection = connection.map_err(failed)?;
            connection.execute_batch(&schema("DATETIME")).map_err(failed)?;
            Self::Sqlite(Arc::new(Mutex::new(connection)))
        } else {
            let (scheme, rest) = url
                .split_once("://")
                .filter(|(scheme, _)| scheme.split('+').next() == Some("postgresql"))
                .ok_or_else(|| {
                    Error::configuration("the audit database URL must start with sqlite:// or postgresql://")
                })?;
            let dialect = scheme.split('+').next().unwrap_or(scheme);
            let config = format!("{dialect}://{rest}")
                .parse()
                .map_err(|_| Error::configuration("invalid PostgreSQL URL for the audit database"))?;
            let history = Self::Postgres(Arc::new(config));
            history
                .connect()
                .await?
                .batch_execute(&schema("TIMESTAMP WITH TIME ZONE"))
                .await
                .map_err(failed)?;
            history
        };
        Ok(history)
    }

    async fn connect(&self) -> Result<tokio_postgres::Client> {
        let Self::Postgres(config) = self else {
            return Err(failed("not a PostgreSQL database"));
        };
        let (client, connection) = config.connect(tls_connector(false)?).await.map_err(failed)?;
        tokio::spawn(connection);
        Ok(client)
    }

    async fn rows<T, F>(&self, sql: String, parameters: Vec<Parameter>, sqlite: F) -> Result<Vec<T>>
    where
        T: Send + 'static + for<'a> tokio_postgres::types::FromSql<'a>,
        F: Fn(&rusqlite::Row<'_>) -> rusqlite::Result<T> + Send + 'static,
    {
        if let Self::Sqlite(connection) = self {
            let connection = Arc::clone(connection);
            let read = move || {
                let connection = connection.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let mut statement = connection.prepare(&sql)?;
                statement
                    .query_map(rusqlite::params_from_iter(parameters), sqlite)?
                    .collect::<rusqlite::Result<Vec<T>>>()
            };
            return tokio::task::spawn_blocking(read).await.map_err(failed)?.map_err(failed);
        }
        let parameters: Vec<_> = parameters.iter().map(Parameter::as_postgres).collect();
        let rows = self.connect().await?.query(&sql, &parameters).await.map_err(failed)?;
        Ok(rows.iter().map(|row| row.get(0)).collect())
    }

    async fn audits(&self, clause: &str, parameters: Vec<Parameter>) -> Result<Vec<Audit>> {
        let documents: Vec<String> = self
            .rows(format!("SELECT document FROM audits {clause}"), parameters, |row| {
                row.get(0)
            })
            .await?;
        documents
            .iter()
            .map(|document| serde_json::from_str(document).map_err(failed))
            .collect()
    }

    pub async fn save(&self, audit: &Audit) -> Result<()> {
        let score = audit.score.as_ref().and_then(|score| i32::try_from(score.value).ok());
        let parameters = vec![
            audit.id.as_str().into(),
            audit.target_name.as_str().into(),
            audit.status.as_str().into(),
            Parameter::Time(audit.created_at),
            Parameter::Integer(score),
            Parameter::Integer(i32::try_from(audit.findings.len()).ok()),
            Parameter::Text(serde_json::to_string(audit).map_err(failed)?),
        ];
        self.rows::<String, _>(SAVE.to_owned(), parameters, |row| row.get(0))
            .await
            .map(|_| ())
    }

    pub async fn get(&self, id: &str) -> Result<Audit> {
        let found = self.audits("WHERE id = $1", vec![id.into()]).await?;
        found
            .into_iter()
            .next()
            .ok_or_else(|| Error::new(ErrorKind::NotFound, format!("audit {id} not found")))
    }

    pub async fn list(&self, limit: u32, offset: u32, target: Option<&str>) -> Result<(Vec<Audit>, i64)> {
        let filter = if target.is_some() { "WHERE target_name = $1" } else { "" };
        let parameters = || target.map(Parameter::from).into_iter().collect::<Vec<_>>();
        let total = self
            .rows(format!("SELECT count(*) FROM audits {filter}"), parameters(), |row| {
                row.get(0)
            })
            .await?;
        let clause = format!("{filter} ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}");
        let audits = self.audits(&clause, parameters()).await?;
        Ok((audits, total.first().copied().unwrap_or(0)))
    }

    pub async fn previous_completed(&self, audit: &Audit) -> Result<Option<Audit>> {
        let parameters = vec![
            audit.target_name.as_str().into(),
            Parameter::Time(audit.created_at),
            audit.id.as_str().into(),
        ];
        let clause = "WHERE target_name = $1 AND status = 'completed' AND created_at < $2 AND id <> $3
            ORDER BY created_at DESC LIMIT 1";
        Ok(self.audits(clause, parameters).await?.into_iter().next())
    }

    pub async fn points(&self, target: &str) -> Result<Vec<HistoryPoint>> {
        let clause =
            format!("WHERE target_name = $1 AND status = 'completed' ORDER BY created_at DESC LIMIT {HISTORY_POINTS}");
        let audits = self.audits(&clause, vec![target.into()]).await?;
        let points = audits.into_iter().rev().filter_map(|audit| {
            let score = audit.score?.value;
            Some(HistoryPoint {
                created_at: audit.created_at,
                score,
            })
        });
        Ok(points.collect())
    }

    pub async fn fail_interrupted(&self) -> Result<usize> {
        let interrupted = self
            .audits("WHERE status IN ('pending', 'running')", Vec::new())
            .await?;
        let count = interrupted.len();
        for mut audit in interrupted {
            audit.status = AuditStatus::Failed;
            audit.error = Some("interrupted by a server stop".to_owned());
            audit.finished_at = Some(utc_now());
            self.save(&audit).await?;
        }
        Ok(count)
    }
}
