use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use chrono::DateTime;
use chrono::Utc;
use serde::Deserialize;
use thiserror::Error;

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub public_base_url: Option<String>,
    pub database_path: PathBuf,
    pub signing_key_env: String,
    pub admin_token_sha256: String,
    #[serde(default)]
    pub devices: Vec<DeviceConfig>,
    #[serde(default)]
    pub enrollments: Vec<EnrollmentConfig>,
    #[serde(default)]
    pub repositories: Vec<RepositoryConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfig {
    pub id: String,
    #[serde(default)]
    pub token_sha256: Option<String>,
    pub policy_path: PathBuf,
    pub sequence: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentConfig {
    pub id: String,
    pub device_id: String,
    pub token_sha256: String,
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub secret_env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryConfig {
    pub id: String,
    pub url: String,
    #[serde(default = "default_restic_path")]
    pub restic_path: PathBuf,
    pub keep_within: String,
    #[serde(default)]
    pub max_repack_size: Option<String>,
    #[serde(default = "default_maintenance_timeout_seconds")]
    pub maintenance_timeout_seconds: u64,
    #[serde(default)]
    pub options: BTreeMap<String, String>,
    #[serde(default)]
    pub secret_env: BTreeMap<String, String>,
}

fn default_restic_path() -> PathBuf {
    PathBuf::from("restic")
}

const MIN_MAINTENANCE_TIMEOUT_SECONDS: u64 = 60;
const MAX_MAINTENANCE_TIMEOUT_SECONDS: u64 = 24 * 60 * 60;

fn default_maintenance_timeout_seconds() -> u64 {
    6 * 60 * 60
}

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let metadata = fs::metadata(path)?;
        if metadata.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge);
        }
        let contents = fs::read_to_string(path)?;
        let mut config: Self = toml::from_str(&contents)?;
        config.validate()?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        config.database_path = resolve_path(base, &config.database_path);
        for device in &mut config.devices {
            device.policy_path = resolve_path(base, &device.policy_path);
        }
        for repository in &mut config.repositories {
            if repository.restic_path.components().count() > 1 {
                repository.restic_path = resolve_path(base, &repository.restic_path);
            }
        }
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        validate_env_name(&self.signing_key_env)?;
        validate_hash(&self.admin_token_sha256)?;
        if let Some(base_url) = self.public_base_url.as_deref() {
            validate_public_base_url(base_url)?;
        }
        let mut device_ids = BTreeSet::new();
        for device in &self.devices {
            validate_id(&device.id)?;
            if let Some(token_hash) = device.token_sha256.as_deref() {
                validate_hash(token_hash)?;
            }
            if device.sequence == 0 || !device_ids.insert(device.id.clone()) {
                return Err(ConfigError::InvalidDevice);
            }
        }
        let mut enrollment_ids = BTreeSet::new();
        for enrollment in &self.enrollments {
            validate_id(&enrollment.id)?;
            validate_id(&enrollment.device_id)?;
            validate_hash(&enrollment.token_sha256)?;
            if !enrollment_ids.insert(enrollment.id.clone())
                || !device_ids.contains(&enrollment.device_id)
                || self.public_base_url.is_none()
            {
                return Err(ConfigError::InvalidEnrollment);
            }
            for (child_name, server_name) in &enrollment.secret_env {
                if !allowed_secret_child_name(child_name) {
                    return Err(ConfigError::InvalidSecretEnvironmentName);
                }
                validate_env_name(server_name)?;
            }
        }
        let mut repository_ids = BTreeSet::new();
        for repository in &self.repositories {
            validate_id(&repository.id)?;
            if !repository_ids.insert(repository.id.clone())
                || repository.url.is_empty()
                || repository.url.len() > 8 * 1024
                || repository.url.contains(['\0', '\r', '\n'])
                || !valid_duration(&repository.keep_within)
                || !(MIN_MAINTENANCE_TIMEOUT_SECONDS..=MAX_MAINTENANCE_TIMEOUT_SECONDS)
                    .contains(&repository.maintenance_timeout_seconds)
                || repository
                    .max_repack_size
                    .as_deref()
                    .is_some_and(|value| !valid_size(value))
            {
                return Err(ConfigError::InvalidRepository);
            }
            for (option, value) in &repository.options {
                if !valid_option_name(option)
                    || value.len() > 4096
                    || value.contains(['\0', '\r', '\n'])
                {
                    return Err(ConfigError::InvalidRepository);
                }
            }
            for (child_name, server_name) in &repository.secret_env {
                if !allowed_secret_child_name(child_name) {
                    return Err(ConfigError::InvalidSecretEnvironmentName);
                }
                validate_env_name(server_name)?;
            }
        }
        Ok(())
    }

    pub fn device(&self, id: &str) -> Option<&DeviceConfig> {
        self.devices.iter().find(|device| device.id == id)
    }

    pub fn repository(&self, id: &str) -> Option<&RepositoryConfig> {
        self.repositories
            .iter()
            .find(|repository| repository.id == id)
    }

    pub fn enrollment(&self, id: &str) -> Option<&EnrollmentConfig> {
        self.enrollments
            .iter()
            .find(|enrollment| enrollment.id == id)
    }
}

fn validate_public_base_url(value: &str) -> Result<(), ConfigError> {
    let url = url::Url::parse(value).map_err(|_| ConfigError::InvalidPublicBaseUrl)?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "::1"));
    if url.cannot_be_a_base()
        || !url.path().ends_with('/')
        || url.query().is_some()
        || url.fragment().is_some()
        || (url.scheme() != "https" && !(url.scheme() == "http" && local))
    {
        Err(ConfigError::InvalidPublicBaseUrl)
    } else {
        Ok(())
    }
}

fn resolve_path(base: &Path, value: &Path) -> PathBuf {
    if value.is_absolute() {
        value.to_owned()
    } else {
        base.join(value)
    }
}

fn validate_id(value: &str) -> Result<(), ConfigError> {
    if value.is_empty()
        || value.len() > 256
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        Err(ConfigError::InvalidId)
    } else {
        Ok(())
    }
}

fn validate_hash(value: &str) -> Result<(), ConfigError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Err(ConfigError::InvalidTokenHash)
    } else {
        Ok(())
    }
}

fn validate_env_name(value: &str) -> Result<(), ConfigError> {
    let mut bytes = value.bytes();
    if !bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_uppercase() || byte == b'_')
        || !bytes.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    {
        Err(ConfigError::InvalidEnvironmentName)
    } else {
        Ok(())
    }
}

fn allowed_secret_child_name(value: &str) -> bool {
    [
        "RESTIC_PASSWORD",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AZURE_ACCOUNT_KEY",
        "B2_ACCOUNT_KEY",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "RCLONE_CONFIG_PASS",
    ]
    .contains(&value)
}

fn valid_duration(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'y' | b'm' | b'd' | b'h'))
        && value.bytes().any(|byte| byte.is_ascii_digit())
}

fn valid_size(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value.bytes().all(|byte| {
            byte.is_ascii_digit()
                || matches!(byte, b'k' | b'K' | b'm' | b'M' | b'g' | b'G' | b't' | b'T')
        })
}

fn valid_option_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 256
        && bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("server configuration exceeds the size limit")]
    TooLarge,
    #[error("configuration contains an invalid identifier")]
    InvalidId,
    #[error("configuration contains an invalid lowercase SHA-256 token hash")]
    InvalidTokenHash,
    #[error("configuration contains an invalid environment variable name")]
    InvalidEnvironmentName,
    #[error("repository secret target is not an allowlisted restic credential variable")]
    InvalidSecretEnvironmentName,
    #[error("configuration contains a duplicate or invalid device")]
    InvalidDevice,
    #[error("configuration contains a duplicate, incomplete, or invalid enrollment")]
    InvalidEnrollment,
    #[error("public_base_url must be an HTTPS base URL (HTTP is allowed only on loopback)")]
    InvalidPublicBaseUrl,
    #[error("configuration contains a duplicate or invalid repository")]
    InvalidRepository,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Toml(#[from] toml::de::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_and_option_validation_reject_argument_injection() {
        assert!(valid_duration("90d"));
        assert!(!valid_duration("30d --keep-last 1"));
        assert!(valid_option_name("s3.region"));
        assert!(!valid_option_name("--password-file"));
        assert!(allowed_secret_child_name("RESTIC_PASSWORD"));
        assert!(!allowed_secret_child_name("PATH"));
    }

    #[test]
    fn checked_in_example_includes_a_bounded_enrollment() {
        let config = ServerConfig::load(Path::new("resticpal-server.example.toml"))
            .expect("example configuration");
        assert_eq!(config.devices.len(), 1);
        assert_eq!(config.enrollments.len(), 1);
        assert_eq!(config.enrollments[0].device_id, config.devices[0].id);
        assert!(config.devices[0].token_sha256.is_none());
    }
}
