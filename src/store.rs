use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use thiserror::Error;

use crate::contracts::DeviceStatusReport;

#[derive(Debug, Clone)]
pub struct Store {
    path: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct MaintenanceJob {
    pub id: i64,
    pub repository_id: String,
    pub state: String,
    pub requested_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
    pub result_code: Option<String>,
}

impl Store {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let store = Self { path };
        let connection = store.connection()?;
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS device_status (
                 device_id TEXT PRIMARY KEY,
                 reported_at TEXT NOT NULL,
                 received_at TEXT NOT NULL,
                 report_json TEXT NOT NULL CHECK(length(report_json) <= 262144)
             );
             CREATE TABLE IF NOT EXISTS maintenance_jobs (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 repository_id TEXT NOT NULL,
                 state TEXT NOT NULL,
                 requested_at TEXT NOT NULL,
                 completed_at TEXT,
                 result_code TEXT
             );
             CREATE UNIQUE INDEX IF NOT EXISTS one_running_job_per_repository
             ON maintenance_jobs(repository_id)
             WHERE state IN ('queued', 'running');",
        )?;
        Ok(store)
    }

    pub fn record_status(&self, report: &DeviceStatusReport) -> Result<(), StoreError> {
        let report_json = serde_json::to_string(report)?;
        if report_json.len() > 256 * 1024 {
            return Err(StoreError::StatusTooLarge);
        }
        self.connection()?.execute(
            "INSERT INTO device_status(device_id, reported_at, received_at, report_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(device_id) DO UPDATE SET
                reported_at = excluded.reported_at,
                received_at = excluded.received_at,
                report_json = excluded.report_json
             WHERE excluded.reported_at >= device_status.reported_at",
            params![
                report.device_id,
                report.reported_at.to_rfc3339(),
                Utc::now().to_rfc3339(),
                report_json
            ],
        )?;
        Ok(())
    }

    pub fn status(&self, device_id: &str) -> Result<Option<serde_json::Value>, StoreError> {
        let document: Option<String> = self
            .connection()?
            .query_row(
                "SELECT report_json FROM device_status WHERE device_id = ?1",
                [device_id],
                |row| row.get(0),
            )
            .optional()?;
        document
            .map(|document| serde_json::from_str(&document).map_err(StoreError::from))
            .transpose()
    }

    pub fn create_maintenance_job(&self, repository_id: &str) -> Result<i64, StoreError> {
        let connection = self.connection()?;
        let result = connection.execute(
            "INSERT INTO maintenance_jobs(repository_id, state, requested_at)
             VALUES (?1, 'queued', ?2)",
            params![repository_id, Utc::now().to_rfc3339()],
        );
        if let Err(rusqlite::Error::SqliteFailure(error, _)) = &result
            && error.code == rusqlite::ErrorCode::ConstraintViolation
        {
            return Err(StoreError::MaintenanceAlreadyActive);
        }
        result?;
        Ok(connection.last_insert_rowid())
    }

    pub fn mark_job_running(&self, id: i64) -> Result<(), StoreError> {
        self.connection()?.execute(
            "UPDATE maintenance_jobs SET state = 'running' WHERE id = ?1 AND state = 'queued'",
            [id],
        )?;
        Ok(())
    }

    pub fn finish_job(&self, id: i64, succeeded: bool, code: &str) -> Result<(), StoreError> {
        self.connection()?.execute(
            "UPDATE maintenance_jobs
             SET state = ?2, completed_at = ?3, result_code = ?4
             WHERE id = ?1",
            params![
                id,
                if succeeded { "succeeded" } else { "failed" },
                Utc::now().to_rfc3339(),
                code
            ],
        )?;
        Ok(())
    }

    pub fn maintenance_job(&self, id: i64) -> Result<Option<MaintenanceJob>, StoreError> {
        self.connection()?
            .query_row(
                "SELECT id, repository_id, state, requested_at, completed_at, result_code
                 FROM maintenance_jobs WHERE id = ?1",
                [id],
                |row| {
                    let requested_at: String = row.get(3)?;
                    let completed_at: Option<String> = row.get(4)?;
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        requested_at,
                        completed_at,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?
            .map(
                |(id, repository_id, state, requested_at, completed_at, result_code)| {
                    Ok(MaintenanceJob {
                        id,
                        repository_id,
                        state,
                        requested_at: parse_date(&requested_at)?,
                        completed_at: completed_at.as_deref().map(parse_date).transpose()?,
                        result_code,
                    })
                },
            )
            .transpose()
    }

    fn connection(&self) -> Result<Connection, StoreError> {
        let connection = Connection::open(&self.path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        Ok(connection)
    }
}

fn parse_date(value: &str) -> Result<DateTime<Utc>, StoreError> {
    value
        .parse()
        .map_err(|_| StoreError::InvalidStoredTimestamp)
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("status report exceeds the storage limit")]
    StatusTooLarge,
    #[error("a maintenance job is already active for this repository")]
    MaintenanceAlreadyActive,
    #[error("database contains an invalid timestamp")]
    InvalidStoredTimestamp,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{
        BackupState, DeviceStatusReport, RepositoryMode, SCHEMA_VERSION, ServiceStatus,
    };

    #[test]
    fn newest_status_and_maintenance_jobs_round_trip() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let store = Store::open(temporary.path().join("state.db")).expect("store");
        let report = DeviceStatusReport {
            schema_version: SCHEMA_VERSION,
            device_id: "laptop-1".to_owned(),
            hostname: "LAPTOP".to_owned(),
            app_version: "0.1.0".to_owned(),
            architecture: "x86_64".to_owned(),
            reported_at: Utc::now(),
            status: ServiceStatus {
                state: BackupState::Idle,
                state_since: Utc::now(),
                last_attempt: None,
                last_success: None,
                next_deadline: None,
                repository_display_name: Some("Primary".to_owned()),
                repository_mode: RepositoryMode::AppendOnly,
                managed_revision: Some("test-1".to_owned()),
                progress: None,
            },
        };
        store.record_status(&report).expect("record status");

        let mut stale = report.clone();
        stale.reported_at -= chrono::Duration::minutes(1);
        stale.hostname = "STALE".to_owned();
        store.record_status(&stale).expect("record stale status");
        assert_eq!(
            store
                .status("laptop-1")
                .expect("load status")
                .expect("stored status")["device_id"],
            "laptop-1"
        );
        assert_eq!(
            store
                .status("laptop-1")
                .expect("load status")
                .expect("stored status")["hostname"],
            "LAPTOP"
        );

        let id = store.create_maintenance_job("primary").expect("create job");
        assert!(matches!(
            store.create_maintenance_job("primary"),
            Err(StoreError::MaintenanceAlreadyActive)
        ));
        store.mark_job_running(id).expect("start job");
        store.finish_job(id, true, "ok").expect("finish job");
        assert_eq!(
            store
                .maintenance_job(id)
                .expect("load job")
                .expect("job")
                .state,
            "succeeded"
        );
    }
}
