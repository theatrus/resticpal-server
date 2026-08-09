use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::collections::BTreeMap;
use thiserror::Error;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::{Zeroize, Zeroizing};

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
pub struct EnrollmentRequest {
    pub schema_version: u32,
    pub device_public_key: String,
    pub request_nonce: String,
    pub hostname: String,
    pub app_version: String,
    pub architecture: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentSecretBundle {
    pub schema_version: u32,
    pub status_token: String,
    pub repository_secrets: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedSecretBundle {
    pub algorithm: String,
    pub ephemeral_public_key: String,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentPayload {
    pub schema_version: u32,
    pub device_id: String,
    pub request_nonce: String,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub manifest_url: String,
    pub status_url: String,
    pub refresh_interval_minutes: u32,
    pub initial_manifest: SignedManifestEnvelope,
    pub secrets: SealedSecretBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedEnrollmentEnvelope {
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

impl EnrollmentRequest {
    pub fn validate(&self) -> Result<[u8; 32], ContractError> {
        if self.schema_version != SCHEMA_VERSION
            || !valid_text(&self.hostname, 256)
            || !valid_text(&self.app_version, 64)
            || !valid_text(&self.architecture, 32)
            || decode_array::<32>(&self.request_nonce).is_err()
        {
            return Err(ContractError::InvalidEnrollmentRequest);
        }
        decode_array::<32>(&self.device_public_key)
            .map_err(|_| ContractError::InvalidEnrollmentRequest)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn create_enrollment(
    request: &EnrollmentRequest,
    device_id: &str,
    manifest_url: String,
    status_url: String,
    initial_manifest: SignedManifestEnvelope,
    status_token: &str,
    repository_secrets: BTreeMap<String, String>,
    signing_key: &SigningKey,
    now: DateTime<Utc>,
) -> Result<SignedEnrollmentEnvelope, ContractError> {
    let device_public_key = PublicKey::from(request.validate()?);
    if !valid_id(device_id)
        || !valid_url(&manifest_url)
        || !valid_url(&status_url)
        || status_token.is_empty()
        || status_token.len() > 4096
    {
        return Err(ContractError::InvalidEnrollmentResponse);
    }
    let mut secrets = EnrollmentSecretBundle {
        schema_version: SCHEMA_VERSION,
        status_token: status_token.to_owned(),
        repository_secrets,
    };
    let secret_bundle = Zeroizing::new(serde_json::to_vec(&secrets)?);
    secrets.status_token.zeroize();
    secrets
        .repository_secrets
        .values_mut()
        .for_each(String::zeroize);
    let ephemeral_secret = EphemeralSecret::random();
    let ephemeral_public_key = PublicKey::from(&ephemeral_secret);
    let shared_secret = ephemeral_secret.diffie_hellman(&device_public_key);
    if !shared_secret.was_contributory() {
        return Err(ContractError::InvalidEnrollmentRequest);
    }
    let mut salt = [0_u8; 32];
    let mut nonce_bytes = [0_u8; 12];
    getrandom::fill(&mut salt).map_err(|_| ContractError::Random)?;
    getrandom::fill(&mut nonce_bytes).map_err(|_| ContractError::Random)?;
    let mut encryption_key = Zeroizing::new([0_u8; 32]);
    Hkdf::<Sha256>::new(Some(&salt), shared_secret.as_bytes())
        .expand(
            b"resticpal enrollment secret bundle v1",
            encryption_key.as_mut(),
        )
        .map_err(|_| ContractError::Encryption)?;
    let cipher = ChaCha20Poly1305::new((&*encryption_key).into());
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &secret_bundle,
                aad: device_id.as_bytes(),
            },
        )
        .map_err(|_| ContractError::Encryption)?;
    let payload = EnrollmentPayload {
        schema_version: SCHEMA_VERSION,
        device_id: device_id.to_owned(),
        request_nonce: request.request_nonce.clone(),
        issued_at: now,
        expires_at: now + Duration::minutes(10),
        manifest_url,
        status_url,
        refresh_interval_minutes: 15,
        initial_manifest,
        secrets: SealedSecretBundle {
            algorithm: "x25519-hkdf-sha256-chacha20poly1305".to_owned(),
            ephemeral_public_key: URL_SAFE_NO_PAD.encode(ephemeral_public_key.as_bytes()),
            salt: URL_SAFE_NO_PAD.encode(salt),
            nonce: URL_SAFE_NO_PAD.encode(nonce_bytes),
            ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
        },
    };
    let payload = serde_json::to_vec(&payload)?;
    Ok(SignedEnrollmentEnvelope {
        schema_version: SCHEMA_VERSION,
        algorithm: "ed25519".to_owned(),
        key_id: "server-primary".to_owned(),
        payload: URL_SAFE_NO_PAD.encode(&payload),
        signature: URL_SAFE_NO_PAD.encode(signing_key.sign(&payload).to_bytes()),
    })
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

fn valid_url(value: &str) -> bool {
    value.len() <= 8 * 1024 && !value.contains(['\0', '\r', '\n'])
}

fn decode_array<const N: usize>(value: &str) -> Result<[u8; N], ()> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ())?
        .try_into()
        .map_err(|_| ())
}

#[derive(Debug, Error)]
pub enum ContractError {
    #[error("policy document is malformed")]
    InvalidPolicy,
    #[error("manifest metadata is malformed")]
    InvalidManifestMetadata,
    #[error("status report is malformed")]
    InvalidStatus,
    #[error("enrollment request is malformed")]
    InvalidEnrollmentRequest,
    #[error("enrollment response is malformed")]
    InvalidEnrollmentResponse,
    #[error("could not encrypt enrollment secrets")]
    Encryption,
    #[error("operating-system random number generation failed")]
    Random,
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
