use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestPayload {
    pub schema_version: u32,
    pub sequence: u64,
    pub issued_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub policy: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifestEnvelope {
    pub schema_version: u32,
    pub algorithm: String,
    pub key_id: String,
    pub payload: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceStatusReport {
    pub schema_version: u32,
    pub device_id: String,
    pub hostname: String,
    pub app_version: String,
    pub architecture: String,
    pub reported_at: DateTime<Utc>,
    pub status: ServiceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceStatus {
    pub state: BackupState,
    pub state_since: DateTime<Utc>,
    pub last_attempt: Option<DateTime<Utc>>,
    pub last_success: Option<DateTime<Utc>>,
    pub next_deadline: Option<DateTime<Utc>>,
    pub repository_display_name: Option<String>,
    pub repository_mode: RepositoryMode,
    pub managed_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<BackupProgress>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum BackupState {
    Unconfigured,
    Idle,
    Waiting { reason: WaitingReason },
    Running { phase: BackupPhase },
    Succeeded,
    SucceededWithWarnings,
    Failed { code: String },
    Cancelled,
    Paused,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitingReason {
    WakeGrace,
    Network,
    PolicyBackoff,
    Battery,
    MeteredNetwork,
    RepositoryValidation,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupPhase {
    PreparingSnapshot,
    Scanning,
    Uploading,
    Finalizing,
    Retention,
    Checking,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupProgress {
    pub percent_done: Option<u8>,
    pub files_done: u64,
    pub total_files: Option<u64>,
    pub bytes_done: u64,
    pub total_bytes: Option<u64>,
    pub error_count: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryMode {
    Standard,
    AppendOnly,
}

impl DeviceStatusReport {
    pub fn validate(&self) -> Result<(), ContractError> {
        let now = Utc::now();
        if self.schema_version != SCHEMA_VERSION
            || !valid_id(&self.device_id)
            || !valid_text(&self.hostname, 256)
            || !valid_text(&self.app_version, 64)
            || !valid_text(&self.architecture, 32)
            || self.reported_at > now + Duration::minutes(5)
            || self.reported_at < now - Duration::days(30)
            || self.status.state_since > now + Duration::minutes(5)
            || self
                .status
                .repository_display_name
                .as_deref()
                .is_some_and(|value| !valid_text(value, 256))
            || self
                .status
                .managed_revision
                .as_deref()
                .is_some_and(|value| !valid_text(value, 256))
            || matches!(&self.status.state, BackupState::Failed { code } if !valid_text(code, 128))
            || self
                .status
                .progress
                .as_ref()
                .and_then(|progress| progress.percent_done)
                .is_some_and(|percent| percent > 100)
        {
            Err(ContractError::InvalidStatus)
        } else {
            Ok(())
        }
    }
}

pub fn sign_policy(
    policy: Value,
    sequence: u64,
    key_id: &str,
    signing_key: &SigningKey,
    now: DateTime<Utc>,
) -> Result<SignedManifestEnvelope, ContractError> {
    validate_policy(&policy)?;
    if sequence == 0 || !valid_text(key_id, 128) {
        return Err(ContractError::InvalidManifestMetadata);
    }
    let payload = ManifestPayload {
        schema_version: SCHEMA_VERSION,
        sequence,
        issued_at: now,
        expires_at: Some(now + Duration::days(7)),
        policy,
    };
    let payload = serde_json::to_vec(&payload)?;
    Ok(SignedManifestEnvelope {
        schema_version: SCHEMA_VERSION,
        algorithm: "ed25519".to_owned(),
        key_id: key_id.to_owned(),
        payload: URL_SAFE_NO_PAD.encode(&payload),
        signature: URL_SAFE_NO_PAD.encode(signing_key.sign(&payload).to_bytes()),
    })
}

fn validate_policy(policy: &Value) -> Result<(), ContractError> {
    let object = policy.as_object().ok_or(ContractError::InvalidPolicy)?;
    if object.get("schema_version").and_then(Value::as_u64) != Some(1)
        || !object
            .get("revision")
            .and_then(Value::as_str)
            .is_some_and(|revision| valid_text(revision, 256))
    {
        Err(ContractError::InvalidPolicy)
    } else {
        Ok(())
    }
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_text(value: &str, limit: usize) -> bool {
    !value.is_empty() && value.len() <= limit && !value.contains(['\0', '\r', '\n'])
}

#[derive(Debug, Error)]
pub enum ContractError {
    #[error("policy document is malformed")]
    InvalidPolicy,
    #[error("manifest metadata is malformed")]
    InvalidManifestMetadata,
    #[error("status report is malformed")]
    InvalidStatus,
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
