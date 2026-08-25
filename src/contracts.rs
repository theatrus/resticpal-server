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
use std::path::{Path, PathBuf};
use thiserror::Error;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::{Zeroize, Zeroizing};

pub const SCHEMA_VERSION: u32 = 1;
pub const MANAGED_POLICY_SCHEMA_VERSION: u32 = 3;
pub const UPDATE_MANAGED_POLICY_SCHEMA_VERSION: u32 = 2;
const LEGACY_MANAGED_POLICY_SCHEMA_VERSION: u32 = 1;

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedPolicyV1 {
    schema_version: u32,
    revision: String,
    #[serde(default)]
    backup: ManagedBackupPolicyV2,
    #[serde(default)]
    repository: ManagedRepositoryPolicyV2,
    #[serde(default)]
    schedule: ManagedSchedulePolicyV2,
    #[serde(default)]
    retention: ManagedRetentionPolicyV2,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedPolicyV2 {
    schema_version: u32,
    revision: String,
    #[serde(default)]
    backup: ManagedBackupPolicyV2,
    #[serde(default)]
    repository: ManagedRepositoryPolicyV2,
    #[serde(default)]
    schedule: ManagedSchedulePolicyV2,
    #[serde(default)]
    retention: ManagedRetentionPolicyV2,
    #[serde(default)]
    updates: ManagedUpdatePolicyV2,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedPolicyV3 {
    schema_version: u32,
    revision: String,
    #[serde(default)]
    backup: ManagedBackupPolicyV2,
    #[serde(default)]
    repository: ManagedRepositoryPolicyV2,
    #[serde(default)]
    schedule: ManagedSchedulePolicyV2,
    #[serde(default)]
    retention: ManagedRetentionPolicyV2,
    #[serde(default)]
    updates: ManagedUpdatePolicyV2,
    #[serde(default)]
    restore: ManagedRestorePolicyV3,
}

#[allow(dead_code)]
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ManagedBackupPolicyV2 {
    paths: Option<ManagedValue<Vec<PathBuf>>>,
    exclusions: Option<ManagedValue<Vec<String>>>,
}

#[allow(dead_code)]
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ManagedRepositoryPolicyV2 {
    display_name: Option<ManagedValue<Option<String>>>,
    url: Option<ManagedValue<Option<String>>>,
    mode: Option<ManagedValue<RepositoryMode>>,
    options: Option<ManagedValue<BTreeMap<String, String>>>,
    secret_refs: Option<ManagedValue<BTreeMap<SecretEnvironmentVariable, String>>>,
}

#[allow(dead_code)]
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ManagedSchedulePolicyV2 {
    interval_hours: Option<ManagedValue<u32>>,
    wake_grace_seconds: Option<ManagedValue<u64>>,
    wake_lock_timeout_seconds: Option<ManagedValue<u64>>,
    allow_on_battery: Option<ManagedValue<bool>>,
    allow_metered_network: Option<ManagedValue<bool>>,
}

#[allow(dead_code)]
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ManagedRetentionPolicyV2 {
    daily: Option<ManagedValue<u32>>,
    weekly: Option<ManagedValue<u32>>,
    monthly: Option<ManagedValue<u32>>,
    yearly: Option<ManagedValue<u32>>,
    prune_interval_days: Option<ManagedValue<u32>>,
}

#[allow(dead_code)]
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ManagedUpdatePolicyV2 {
    automatic_install: Option<ManagedValue<bool>>,
}

#[allow(dead_code)]
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ManagedRestorePolicyV3 {
    #[serde(default, deserialize_with = "deserialize_managed_restore_enabled")]
    enabled: Option<ManagedValue<bool>>,
}

fn deserialize_managed_restore_enabled<'de, D>(
    deserializer: D,
) -> Result<Option<ManagedValue<bool>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    ManagedValue::<bool>::deserialize(deserializer).map(Some)
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedValue<T> {
    value: T,
    #[serde(default)]
    locked: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
enum SecretEnvironmentVariable {
    #[serde(rename = "RESTIC_PASSWORD")]
    ResticPassword,
    #[serde(rename = "AWS_ACCESS_KEY_ID")]
    AwsAccessKeyId,
    #[serde(rename = "AWS_SECRET_ACCESS_KEY")]
    AwsSecretAccessKey,
    #[serde(rename = "AWS_SESSION_TOKEN")]
    AwsSessionToken,
    #[serde(rename = "AZURE_ACCOUNT_KEY")]
    AzureAccountKey,
    #[serde(rename = "B2_ACCOUNT_KEY")]
    B2AccountKey,
    #[serde(rename = "GOOGLE_APPLICATION_CREDENTIALS")]
    GoogleApplicationCredentials,
    #[serde(rename = "RCLONE_CONFIG_PASS")]
    RcloneConfigPassword,
}

impl ManagedPolicyV1 {
    fn validate(&self) -> bool {
        self.schema_version == LEGACY_MANAGED_POLICY_SCHEMA_VERSION
            && valid_text(&self.revision, 256)
            && self.backup.validate()
            && self.repository.validate()
            && self.schedule.validate()
            && self.retention.validate()
    }
}

impl ManagedPolicyV2 {
    fn validate(&self) -> bool {
        self.schema_version == UPDATE_MANAGED_POLICY_SCHEMA_VERSION
            && valid_text(&self.revision, 256)
            && self.backup.validate()
            && self.repository.validate()
            && self.schedule.validate()
            && self.retention.validate()
    }
}

impl ManagedPolicyV3 {
    fn validate(&self) -> bool {
        self.schema_version == MANAGED_POLICY_SCHEMA_VERSION
            && valid_text(&self.revision, 256)
            && self.backup.validate()
            && self.repository.validate()
            && self.schedule.validate()
            && self.retention.validate()
    }
}

impl ManagedBackupPolicyV2 {
    fn validate(&self) -> bool {
        self.paths.as_ref().is_none_or(|managed| {
            managed.value.len() <= 128
                && managed
                    .value
                    .iter()
                    .all(|path| valid_windows_backup_path(path))
        }) && self.exclusions.as_ref().is_none_or(|managed| {
            managed.value.len() <= 512
                && managed.value.iter().all(|value| {
                    !value.is_empty()
                        && value.chars().count() <= 1_024
                        && !value.contains(['\0', '\r', '\n'])
                })
        })
    }
}

impl ManagedRepositoryPolicyV2 {
    fn validate(&self) -> bool {
        self.display_name.as_ref().is_none_or(|managed| {
            managed.value.as_ref().is_none_or(|value| {
                !value.trim().is_empty()
                    && value.chars().count() <= 256
                    && !value.contains(['\0', '\r', '\n'])
            })
        }) && self.url.as_ref().is_none_or(|managed| {
            managed.value.as_ref().is_none_or(|value| {
                !value.trim().is_empty()
                    && value.chars().count() <= 8 * 1_024
                    && !value.contains(['\0', '\r', '\n'])
            })
        }) && self.options.as_ref().is_none_or(|managed| {
            managed.value.len() <= 64
                && managed.value.iter().all(|(key, value)| {
                    valid_repository_option_name(key)
                        && value.chars().count() <= 4 * 1_024
                        && !value.contains(['\0', '\r', '\n'])
                })
        }) && self.secret_refs.as_ref().is_none_or(|managed| {
            managed.value.len() <= 8
                && managed
                    .value
                    .values()
                    .all(|reference| valid_secret_reference(reference))
        })
    }
}

impl ManagedSchedulePolicyV2 {
    fn validate(&self) -> bool {
        self.interval_hours
            .as_ref()
            .is_none_or(|managed| (1..=24 * 365).contains(&managed.value))
            && self
                .wake_grace_seconds
                .as_ref()
                .is_none_or(|managed| managed.value <= 24 * 60 * 60)
            && self
                .wake_lock_timeout_seconds
                .as_ref()
                .is_none_or(|managed| (1..=24 * 60 * 60).contains(&managed.value))
    }
}

impl ManagedRetentionPolicyV2 {
    fn validate(&self) -> bool {
        let counts = [
            self.daily.as_ref(),
            self.weekly.as_ref(),
            self.monthly.as_ref(),
            self.yearly.as_ref(),
        ];
        counts
            .into_iter()
            .flatten()
            .all(|managed| managed.value <= 10_000)
            && !counts
                .into_iter()
                .all(|managed| managed.is_some_and(|value| value.value == 0))
            && self
                .prune_interval_days
                .as_ref()
                .is_none_or(|managed| (1..=365).contains(&managed.value))
    }
}

fn valid_windows_backup_path(path: &Path) -> bool {
    let value = path.to_string_lossy();
    let bytes = value.as_bytes();
    let rooted_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    let unc_or_device = ["\\\\", "//"].into_iter().any(|prefix| {
        value.strip_prefix(prefix).is_some_and(|remainder| {
            !remainder.starts_with('\\') && !remainder.starts_with('/') && {
                let mut components = remainder.split(['\\', '/']);
                components
                    .next()
                    .is_some_and(|component| !component.is_empty())
                    && components
                        .next()
                        .is_some_and(|component| !component.is_empty())
            }
        })
    });
    !value.is_empty()
        && value.encode_utf16().count() <= 32_767
        && !value.contains('\0')
        && (rooted_drive || unc_or_device)
}

fn valid_repository_option_name(value: &str) -> bool {
    let mut characters = value.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric())
        && characters.all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
        })
}

fn valid_secret_reference(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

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
    let schema_version = object
        .get("schema_version")
        .and_then(Value::as_u64)
        .ok_or(ContractError::InvalidPolicy)?;
    if !object
        .get("revision")
        .and_then(Value::as_str)
        .is_some_and(|revision| valid_text(revision, 256))
    {
        return Err(ContractError::InvalidPolicy);
    }

    match schema_version {
        value if value == u64::from(LEGACY_MANAGED_POLICY_SCHEMA_VERSION) => {
            // v1 is frozen and must reject every unknown top-level or nested
            // field exactly as its strict Windows clients do.
            let parsed: ManagedPolicyV1 =
                serde_json::from_value(policy.clone()).map_err(|_| ContractError::InvalidPolicy)?;
            if parsed.validate() {
                Ok(())
            } else {
                Err(ContractError::InvalidPolicy)
            }
        }
        value if value == u64::from(UPDATE_MANAGED_POLICY_SCHEMA_VERSION) => {
            let parsed: ManagedPolicyV2 =
                serde_json::from_value(policy.clone()).map_err(|_| ContractError::InvalidPolicy)?;
            if parsed.validate() {
                Ok(())
            } else {
                Err(ContractError::InvalidPolicy)
            }
        }
        value if value == u64::from(MANAGED_POLICY_SCHEMA_VERSION) => {
            let parsed: ManagedPolicyV3 =
                serde_json::from_value(policy.clone()).map_err(|_| ContractError::InvalidPolicy)?;
            if parsed.validate() {
                Ok(())
            } else {
                Err(ContractError::InvalidPolicy)
            }
        }
        _ => Err(ContractError::InvalidPolicy),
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
    !value.trim().is_empty()
        && value.chars().count() <= limit
        && !value.contains(['\0', '\r', '\n'])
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sign(policy: Value) -> Result<SignedManifestEnvelope, ContractError> {
        sign_policy(
            policy,
            1,
            "test-key",
            &SigningKey::from_bytes(&[7_u8; 32]),
            Utc::now(),
        )
    }

    #[test]
    fn legacy_policy_without_updates_remains_accepted() {
        assert!(
            sign(json!({
                "schema_version": 1,
                "revision": "legacy-policy",
                "schedule": {
                    "interval_hours": { "value": 24, "locked": false }
                }
            }))
            .is_ok()
        );
    }

    #[test]
    fn legacy_policy_cannot_smuggle_the_v2_updates_member() {
        for updates in [
            json!({}),
            json!({ "automatic_install": { "value": true, "locked": true } }),
        ] {
            assert!(matches!(
                sign(json!({
                    "schema_version": 1,
                    "revision": "not-v1-compatible",
                    "updates": updates
                })),
                Err(ContractError::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn legacy_policy_rejects_unknown_and_malformed_fields() {
        for policy in [
            json!({
                "schema_version": 1,
                "revision": "unknown-top-level",
                "run_this_command": "never"
            }),
            json!({
                "schema_version": 1,
                "revision": "unknown-nested",
                "schedule": { "future_setting": { "value": true } }
            }),
            json!({
                "schema_version": 1,
                "revision": "malformed-schedule",
                "schedule": { "interval_hours": { "value": 0 } }
            }),
            json!({
                "schema_version": 1,
                "revision": "restore-smuggled",
                "restore": null
            }),
        ] {
            assert!(matches!(sign(policy), Err(ContractError::InvalidPolicy)));
        }
    }

    #[test]
    fn schema_v2_accepts_locked_or_recommended_automatic_install() {
        for locked in [false, true] {
            assert!(
                sign(json!({
                    "schema_version": UPDATE_MANAGED_POLICY_SCHEMA_VERSION,
                    "revision": format!("automatic-updates-{locked}"),
                    "updates": {
                        "automatic_install": {
                            "value": true,
                            "locked": locked
                        }
                    }
                }))
                .is_ok()
            );
        }
    }

    #[test]
    fn schema_v2_rejects_malformed_or_unknown_update_fields() {
        for updates in [
            json!({ "automatic_install": { "value": "yes" } }),
            json!({ "automatic_install": { "value": true, "future": true } }),
            json!({ "future_update_mode": { "value": true } }),
        ] {
            assert!(matches!(
                sign(json!({
                    "schema_version": UPDATE_MANAGED_POLICY_SCHEMA_VERSION,
                    "revision": "invalid-updates",
                    "updates": updates
                })),
                Err(ContractError::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn schema_v2_rejects_values_the_windows_client_cannot_apply() {
        let invalid_policies = [
            json!({
                "schema_version": 2,
                "revision": "   ",
            }),
            json!({
                "schema_version": 2,
                "revision": "relative-path",
                "backup": { "paths": { "value": ["relative\\Documents"] } }
            }),
            json!({
                "schema_version": 2,
                "revision": "invalid-exclusion",
                "backup": { "exclusions": { "value": ["line1\nline2"] } }
            }),
            json!({
                "schema_version": 2,
                "revision": "invalid-repository",
                "repository": {
                    "display_name": { "value": "   " },
                    "options": { "value": { "--inject": "value" } }
                }
            }),
            json!({
                "schema_version": 2,
                "revision": "invalid-secret-key",
                "repository": {
                    "secret_refs": { "value": { "UNSUPPORTED_SECRET": "secret-1" } }
                }
            }),
            json!({
                "schema_version": 2,
                "revision": "invalid-secret-reference",
                "repository": {
                    "secret_refs": { "value": { "RESTIC_PASSWORD": "Not Valid" } }
                }
            }),
            json!({
                "schema_version": 2,
                "revision": "invalid-schedule",
                "schedule": {
                    "interval_hours": { "value": 0 },
                    "wake_lock_timeout_seconds": { "value": 86401 }
                }
            }),
            json!({
                "schema_version": 2,
                "revision": "invalid-retention",
                "retention": {
                    "daily": { "value": 10001 },
                    "prune_interval_days": { "value": 0 }
                }
            }),
            json!({
                "schema_version": 2,
                "revision": "empty-retention",
                "retention": {
                    "daily": { "value": 0 },
                    "weekly": { "value": 0 },
                    "monthly": { "value": 0 },
                    "yearly": { "value": 0 }
                }
            }),
        ];

        for policy in invalid_policies {
            assert!(matches!(sign(policy), Err(ContractError::InvalidPolicy)));
        }
    }

    #[test]
    fn schema_v2_rejects_incomplete_windows_backup_roots() {
        for path in [
            "relative\\Documents",
            "\\\\",
            "\\\\server",
            "\\\\server\\\\share",
            "//",
            "//server",
            "//server//share",
            "\\\\?\\",
            "\\\\.\\",
        ] {
            assert!(matches!(
                sign(json!({
                    "schema_version": 2,
                    "revision": "invalid-windows-root",
                    "backup": { "paths": { "value": [path] } }
                })),
                Err(ContractError::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn schema_v2_accepts_drive_unc_and_device_backup_roots() {
        assert!(
            sign(json!({
                "schema_version": 2,
                "revision": "windows-roots",
                "backup": {
                    "paths": {
                        "value": ["C:\\", "\\\\server\\share", "//server/share", "\\\\?\\C:\\data"]
                    }
                }
            }))
            .is_ok()
        );
    }

    #[test]
    fn schema_v2_rejects_unknown_top_level_fields() {
        assert!(matches!(
            sign(json!({
                "schema_version": UPDATE_MANAGED_POLICY_SCHEMA_VERSION,
                "revision": "unknown-field",
                "updates": {},
                "run_this_command": "never"
            })),
            Err(ContractError::InvalidPolicy)
        ));
    }

    #[test]
    fn checked_in_schema_describes_the_v2_update_contract() {
        let schema: Value =
            serde_json::from_str(include_str!("../contracts/managed-policy-v2.schema.json"))
                .expect("managed policy schema is valid JSON");

        assert_eq!(
            schema["properties"]["schema_version"]["const"],
            UPDATE_MANAGED_POLICY_SCHEMA_VERSION
        );
        assert_eq!(
            schema["properties"]["updates"]["$ref"],
            "#/$defs/managedUpdates"
        );
    }

    #[test]
    fn schema_v2_is_frozen_and_cannot_smuggle_restore() {
        for restore in [
            Value::Null,
            json!({}),
            json!({ "enabled": { "value": true, "locked": true } }),
        ] {
            assert!(matches!(
                sign(json!({
                    "schema_version": UPDATE_MANAGED_POLICY_SCHEMA_VERSION,
                    "revision": "frozen-v2",
                    "restore": restore
                })),
                Err(ContractError::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn schema_v3_accepts_locked_recommended_or_omitted_restore() {
        for locked in [false, true] {
            assert!(
                sign(json!({
                    "schema_version": MANAGED_POLICY_SCHEMA_VERSION,
                    "revision": format!("restore-{locked}"),
                    "updates": { "automatic_install": { "value": true } },
                    "restore": {
                        "enabled": { "value": true, "locked": locked }
                    }
                }))
                .is_ok()
            );
        }
        assert!(
            sign(json!({
                "schema_version": MANAGED_POLICY_SCHEMA_VERSION,
                "revision": "restore-denied-by-default"
            }))
            .is_ok()
        );
    }

    #[test]
    fn schema_v3_rejects_unknown_or_malformed_restore() {
        for restore in [
            Value::Null,
            json!({ "enabled": null }),
            json!({ "enabled": { "value": "yes" } }),
            json!({ "enabled": { "value": true, "future": true } }),
            json!({ "future_restore_mode": { "value": true } }),
        ] {
            assert!(matches!(
                sign(json!({
                    "schema_version": MANAGED_POLICY_SCHEMA_VERSION,
                    "revision": "invalid-restore",
                    "restore": restore
                })),
                Err(ContractError::InvalidPolicy)
            ));
        }
        assert!(matches!(
            sign(json!({
                "schema_version": MANAGED_POLICY_SCHEMA_VERSION,
                "revision": "unknown-field",
                "restore": {},
                "run_this_command": "never"
            })),
            Err(ContractError::InvalidPolicy)
        ));
    }

    #[test]
    fn checked_in_schema_describes_the_v3_restore_contract() {
        let schema: Value =
            serde_json::from_str(include_str!("../contracts/managed-policy-v3.schema.json"))
                .expect("managed policy schema is valid JSON");

        assert_eq!(
            schema["properties"]["schema_version"]["const"],
            MANAGED_POLICY_SCHEMA_VERSION
        );
        assert_eq!(
            schema["properties"]["restore"]["$ref"],
            "#/$defs/managedRestore"
        );
        assert_eq!(
            schema["$defs"]["managedRestore"]["properties"]["enabled"]["$ref"],
            "managed-policy-v2.json#/$defs/managedBoolean"
        );

        let previous_schema: Value =
            serde_json::from_str(include_str!("../contracts/managed-policy-v2.schema.json"))
                .expect("frozen managed policy schema is valid JSON");
        let previous_id = previous_schema["$id"]
            .as_str()
            .expect("frozen managed policy schema declares its canonical identifier");
        for section in ["backup", "repository", "schedule", "retention", "updates"] {
            let reference = schema["properties"][section]["$ref"]
                .as_str()
                .expect("managed section refers to the frozen schema");
            assert!(
                previous_id.ends_with(
                    reference
                        .split('#')
                        .next()
                        .expect("schema reference contains a document identifier")
                ),
                "v3 {section} reference must resolve to the frozen v2 schema's canonical identifier"
            );
        }
    }

    #[test]
    fn checked_in_signed_and_plain_examples_use_valid_v3_policy() {
        let signed_policy: Value =
            serde_json::from_str(include_str!("../policies/example-laptop.json"))
                .expect("signed policy example is valid JSON");
        assert_eq!(
            signed_policy["schema_version"],
            MANAGED_POLICY_SCHEMA_VERSION
        );
        assert_eq!(signed_policy["restore"]["enabled"]["value"], true);
        assert!(sign(signed_policy).is_ok());

        let plain_manifest: ManifestPayload =
            serde_json::from_str(include_str!("../examples/plain-manifest.json"))
                .expect("plain manifest example is valid JSON");
        assert_eq!(plain_manifest.schema_version, SCHEMA_VERSION);
        assert_eq!(
            plain_manifest.policy["schema_version"],
            MANAGED_POLICY_SCHEMA_VERSION
        );
        assert_eq!(plain_manifest.policy["restore"]["enabled"]["value"], true);
        assert!(sign(plain_manifest.policy).is_ok());
    }
}
