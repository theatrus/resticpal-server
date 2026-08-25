mod auth;
mod config;
mod contracts;
mod maintenance;
mod store;

use std::env;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use config::ServerConfig;
use contracts::{DeviceStatusReport, EnrollmentRequest, create_enrollment, sign_policy};
use ed25519_dalek::SigningKey;
use serde::Serialize;
use serde_json::{Value, json};
use store::{MaintenanceJob, Store};
use thiserror::Error;
use zeroize::Zeroizing;

const MAX_POLICY_BYTES: u64 = 1024 * 1024;

#[derive(Clone)]
struct AppState {
    config: Arc<ServerConfig>,
    signing_key: Arc<SigningKey>,
    store: Store,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("resticpal-server failed: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), ServerError> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    match arguments.first().map(String::as_str) {
        Some("hash-token") => {
            let mut token = String::new();
            io::stdin().read_line(&mut token)?;
            let token = token.trim_end_matches(['\r', '\n']);
            if token.is_empty() {
                return Err(ServerError::EmptyToken);
            }
            println!("{}", auth::token_sha256(token.as_bytes()));
            Ok(())
        }
        Some("keygen") => {
            let mut seed = Zeroizing::new([0_u8; 32]);
            getrandom::fill(seed.as_mut()).map_err(|_| ServerError::Random)?;
            let key = SigningKey::from_bytes(&seed);
            println!("private={}", URL_SAFE_NO_PAD.encode(*seed));
            println!(
                "public={}",
                URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())
            );
            Ok(())
        }
        Some("maintain") => {
            let config_path = argument_path(&arguments, 1)?;
            let repository_id = arguments.get(2).ok_or(ServerError::Usage)?;
            let config = ServerConfig::load(config_path)?;
            let repository = config
                .repository(repository_id)
                .ok_or(ServerError::RepositoryNotFound)?;
            let result = maintenance::run(repository)?;
            println!("{}", result.code);
            if result.succeeded {
                Ok(())
            } else {
                Err(ServerError::MaintenanceFailed)
            }
        }
        Some("bootstrap-url") => {
            let config_path = argument_path(&arguments, 1)?;
            let enrollment_id = arguments.get(2).ok_or(ServerError::Usage)?;
            print_bootstrap_url(config_path, enrollment_id)
        }
        Some("serve") | None => {
            let config_path = if !arguments.is_empty() {
                argument_path(&arguments, 1)?
            } else {
                Path::new("resticpal-server.toml")
            };
            serve(config_path).await
        }
        _ => Err(ServerError::Usage),
    }
}

fn argument_path(arguments: &[String], index: usize) -> Result<&Path, ServerError> {
    arguments
        .get(index)
        .map(Path::new)
        .ok_or(ServerError::Usage)
}

async fn serve(config_path: &Path) -> Result<(), ServerError> {
    let config = Arc::new(ServerConfig::load(config_path)?);
    let signing_key = Arc::new(load_signing_key(&config.signing_key_env)?);
    let store = Store::open(&config.database_path)?;
    let state = AppState {
        config: Arc::clone(&config),
        signing_key,
        store,
    };
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    println!("resticpal-server listening on {}", config.listen);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/v1/enroll/{enrollment_id}", post(enroll))
        .route("/v1/manifest/{device_id}", get(manifest))
        .route("/v1/status", post(record_status))
        .route("/v1/devices/{device_id}/status", get(device_status))
        .route(
            "/v1/repositories/{repository_id}/maintenance",
            post(start_maintenance),
        )
        .route("/v1/maintenance/{job_id}", get(maintenance_status))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .with_state(state)
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok", "version": env!("CARGO_PKG_VERSION")}))
}

async fn enroll(
    State(state): State<AppState>,
    AxumPath(enrollment_id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<EnrollmentRequest>,
) -> Result<Json<contracts::SignedEnrollmentEnvelope>, ApiError> {
    let enrollment = state
        .config
        .enrollment(&enrollment_id)
        .cloned()
        .ok_or(ApiError::NotFound)?;
    if enrollment
        .expires_at
        .is_some_and(|expiry| expiry < Utc::now())
    {
        return Err(ApiError::Gone);
    }
    if !auth::bearer_matches(&headers, &enrollment.token_sha256) {
        return Err(ApiError::Unauthorized);
    }
    request.validate()?;
    let device = state
        .config
        .device(&enrollment.device_id)
        .ok_or(ApiError::NotFound)?;
    let policy = read_json_bounded(&device.policy_path, MAX_POLICY_BYTES)?;
    if policy_contains_repository_secret_references(&policy) {
        return Err(ApiError::EnrollmentPolicyContainsSecretReferences);
    }
    let policy_schema_version = policy
        .get("schema_version")
        .and_then(Value::as_u64)
        .unwrap_or_default();
    let manifest = sign_policy(
        policy,
        device.sequence,
        "server-primary",
        &state.signing_key,
        Utc::now(),
    )?;
    if !client_supports_managed_policy(&request.app_version, policy_schema_version) {
        return Err(ApiError::UpgradeRequired);
    }
    let (manifest_url, status_url) = management_urls(&state.config, &device.id)?;
    let mut token_bytes = Zeroizing::new([0_u8; 32]);
    getrandom::fill(token_bytes.as_mut()).map_err(|_| ApiError::Random)?;
    let status_token = Zeroizing::new(URL_SAFE_NO_PAD.encode(*token_bytes));
    let repository_secrets = enrollment
        .secret_env
        .iter()
        .map(|(child_name, server_name)| {
            env::var(server_name)
                .map(|value| (child_name.clone(), value))
                .map_err(|_| ApiError::MissingEnrollmentSecret)
        })
        .collect::<Result<std::collections::BTreeMap<_, _>, _>>()?;
    let response = create_enrollment(
        &request,
        &device.id,
        manifest_url,
        status_url,
        manifest,
        &status_token,
        repository_secrets,
        &state.signing_key,
        Utc::now(),
    )?;
    let token_hash = auth::token_sha256(status_token.as_bytes());
    let metadata = json!({
        "hostname": request.hostname,
        "app_version": request.app_version,
        "architecture": request.architecture
    });
    let store = state.store.clone();
    let device_id = device.id.clone();
    let device_public_key = request.device_public_key.clone();
    tokio::task::spawn_blocking(move || {
        store.consume_enrollment(
            &enrollment_id,
            &device_id,
            &token_hash,
            &device_public_key,
            &metadata,
        )
    })
    .await?
    .map_err(|error| match error {
        store::StoreError::EnrollmentAlreadyConsumed => ApiError::Gone,
        error => ApiError::Store(error),
    })?;
    Ok(Json(response))
}

async fn manifest(
    State(state): State<AppState>,
    AxumPath(device_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<contracts::SignedManifestEnvelope>, ApiError> {
    let device = state.config.device(&device_id).ok_or(ApiError::NotFound)?;
    if authorize_device(&state, &headers, &device_id)
        .await?
        .is_none()
    {
        return Err(ApiError::Unauthorized);
    }
    let policy = read_json_bounded(&device.policy_path, MAX_POLICY_BYTES)?;
    let envelope = sign_policy(
        policy,
        device.sequence,
        "server-primary",
        &state.signing_key,
        Utc::now(),
    )?;
    Ok(Json(envelope))
}

async fn record_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(report): Json<DeviceStatusReport>,
) -> Result<StatusCode, ApiError> {
    report.validate()?;
    let authorization = authorize_device(&state, &headers, &report.device_id).await?;
    if authorization.is_none() {
        return Err(ApiError::Unauthorized);
    }
    let store = state.store.clone();
    let confirm_new_token = authorization == Some(DeviceAuthorization::EnrolledCurrent);
    tokio::task::spawn_blocking(move || {
        store.record_status(&report)?;
        if confirm_new_token {
            store.confirm_enrolled_token(&report.device_id)?;
        }
        Ok::<(), store::StoreError>(())
    })
    .await??;
    Ok(StatusCode::NO_CONTENT)
}

async fn device_status(
    State(state): State<AppState>,
    AxumPath(device_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    require_admin(&state, &headers)?;
    if state.config.device(&device_id).is_none() {
        return Err(ApiError::NotFound);
    }
    let store = state.store.clone();
    let status = tokio::task::spawn_blocking(move || store.status(&device_id)).await??;
    status.map(Json).ok_or(ApiError::NotFound)
}

async fn start_maintenance(
    State(state): State<AppState>,
    AxumPath(repository_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<JobAccepted>), ApiError> {
    require_admin(&state, &headers)?;
    let repository = state
        .config
        .repository(&repository_id)
        .cloned()
        .ok_or(ApiError::NotFound)?;
    let store = state.store.clone();
    let create_store = store.clone();
    let create_repository_id = repository_id.clone();
    let job_id = tokio::task::spawn_blocking(move || {
        create_store.create_maintenance_job(&create_repository_id)
    })
    .await?
    .map_err(|error| match error {
        store::StoreError::MaintenanceAlreadyActive => ApiError::Conflict,
        error => ApiError::Store(error),
    })?;

    tokio::spawn(async move {
        let running_store = store.clone();
        let _ = tokio::task::spawn_blocking(move || running_store.mark_job_running(job_id)).await;
        let result = tokio::task::spawn_blocking(move || maintenance::run(&repository)).await;
        let (succeeded, code) = match result {
            Ok(Ok(result)) => (result.succeeded, result.code),
            Ok(Err(_)) | Err(_) => (false, "maintenance_worker_failed".to_owned()),
        };
        let _ =
            tokio::task::spawn_blocking(move || store.finish_job(job_id, succeeded, &code)).await;
    });

    Ok((StatusCode::ACCEPTED, Json(JobAccepted { job_id })))
}

async fn maintenance_status(
    State(state): State<AppState>,
    AxumPath(job_id): AxumPath<i64>,
    headers: HeaderMap,
) -> Result<Json<MaintenanceJob>, ApiError> {
    require_admin(&state, &headers)?;
    let store = state.store.clone();
    let job = tokio::task::spawn_blocking(move || store.maintenance_job(job_id)).await??;
    job.map(Json).ok_or(ApiError::NotFound)
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    if auth::bearer_matches(headers, &state.config.admin_token_sha256) {
        Ok(())
    } else {
        Err(ApiError::Unauthorized)
    }
}

async fn authorize_device(
    state: &AppState,
    headers: &HeaderMap,
    device_id: &str,
) -> Result<Option<DeviceAuthorization>, ApiError> {
    let device = state
        .config
        .device(device_id)
        .ok_or(ApiError::Unauthorized)?;
    if device
        .token_sha256
        .as_deref()
        .is_some_and(|hash| auth::bearer_matches(headers, hash))
    {
        return Ok(Some(DeviceAuthorization::Static));
    }
    // SQLite access is blocking; keep it off the async runtime worker so a busy
    // database cannot stall unrelated requests (this path runs for every
    // manifest fetch and status post, authenticated or not).
    let store = state.store.clone();
    let lookup_device_id = device_id.to_owned();
    let Some((current, previous)) =
        tokio::task::spawn_blocking(move || store.enrolled_token_hashes(&lookup_device_id))
            .await??
    else {
        return Ok(None);
    };
    if auth::bearer_matches(headers, &current) {
        Ok(Some(DeviceAuthorization::EnrolledCurrent))
    } else if previous
        .as_deref()
        .is_some_and(|hash| auth::bearer_matches(headers, hash))
    {
        Ok(Some(DeviceAuthorization::EnrolledPrevious))
    } else {
        Ok(None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceAuthorization {
    Static,
    EnrolledCurrent,
    EnrolledPrevious,
}

fn management_urls(config: &ServerConfig, device_id: &str) -> Result<(String, String), ApiError> {
    let base = config
        .public_base_url
        .as_deref()
        .ok_or(ApiError::MissingPublicBaseUrl)?;
    let base = url::Url::parse(base).map_err(|_| ApiError::MissingPublicBaseUrl)?;
    let manifest = base
        .join(&format!("v1/manifest/{device_id}"))
        .map_err(|_| ApiError::MissingPublicBaseUrl)?;
    let status = base
        .join("v1/status")
        .map_err(|_| ApiError::MissingPublicBaseUrl)?;
    Ok((manifest.to_string(), status.to_string()))
}

fn client_supports_managed_policy(app_version: &str, policy_schema_version: u64) -> bool {
    if policy_schema_version <= 1 {
        return true;
    }
    let minimum_version = match policy_schema_version {
        version if version == u64::from(contracts::UPDATE_MANAGED_POLICY_SCHEMA_VERSION) => {
            (1, 0, 7)
        }
        version if version == u64::from(contracts::MANAGED_POLICY_SCHEMA_VERSION) => (1, 0, 9),
        _ => return false,
    };

    parse_product_version(app_version).is_some_and(|version| version >= minimum_version)
}

fn policy_contains_repository_secret_references(policy: &Value) -> bool {
    policy
        .get("repository")
        .and_then(Value::as_object)
        .is_some_and(|repository| repository.contains_key("secret_refs"))
}

fn parse_product_version(value: &str) -> Option<(u32, u32, u32)> {
    let mut parts = value.split('.');
    let version = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(version)
}

fn print_bootstrap_url(config_path: &Path, enrollment_id: &str) -> Result<(), ServerError> {
    let config = ServerConfig::load(config_path)?;
    let enrollment = config
        .enrollment(enrollment_id)
        .ok_or(ServerError::EnrollmentNotFound)?;
    let mut token = Zeroizing::new(String::new());
    io::stdin().read_line(&mut token)?;
    let token = token.trim_end_matches(['\r', '\n']);
    if token.is_empty() || auth::token_sha256(token.as_bytes()) != enrollment.token_sha256 {
        return Err(ServerError::InvalidEnrollmentToken);
    }
    let signing_key = load_signing_key(&config.signing_key_env)?;
    let mut url = url::Url::parse(
        config
            .public_base_url
            .as_deref()
            .ok_or(ServerError::MissingPublicBaseUrl)?,
    )?;
    url = url.join(&format!("v1/enroll/{enrollment_id}"))?;
    let fragment = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("token", token)
        .append_pair(
            "key",
            &URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes()),
        )
        .append_pair("key_id", "server-primary")
        .finish();
    url.set_fragment(Some(&fragment));
    println!("{url}");
    Ok(())
}

fn load_signing_key(environment_name: &str) -> Result<SigningKey, ServerError> {
    let encoded =
        Zeroizing::new(env::var(environment_name).map_err(|_| ServerError::MissingSigningKey)?);
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(|_| ServerError::InvalidSigningKey)?,
    );
    let seed = Zeroizing::new(
        decoded
            .as_slice()
            .try_into()
            .map_err(|_| ServerError::InvalidSigningKey)?,
    );
    Ok(SigningKey::from_bytes(&seed))
}

fn read_json_bounded(path: &Path, limit: u64) -> Result<Value, ApiError> {
    let mut file = std::fs::File::open(path)?;
    let mut contents = Vec::new();
    Read::by_ref(&mut file)
        .take(limit + 1)
        .read_to_end(&mut contents)?;
    if contents.len() as u64 > limit {
        return Err(ApiError::PayloadTooLarge);
    }
    Ok(serde_json::from_slice(&contents)?)
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[derive(Debug, Serialize)]
struct JobAccepted {
    job_id: i64,
}

#[derive(Debug, Error)]
enum ApiError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("not found")]
    NotFound,
    #[error("a maintenance job is already active")]
    Conflict,
    #[error("enrollment is expired or already consumed")]
    Gone,
    #[error("the client must be upgraded before enrolling into this policy schema")]
    UpgradeRequired,
    #[error("enrollment policies must receive repository secrets through the sealed bundle")]
    EnrollmentPolicyContainsSecretReferences,
    #[error("payload exceeds the size limit")]
    PayloadTooLarge,
    #[error("public management URL is unavailable")]
    MissingPublicBaseUrl,
    #[error("an enrollment secret environment variable is missing")]
    MissingEnrollmentSecret,
    #[error("operating-system random number generation failed")]
    Random,
    #[error(transparent)]
    Contract(#[from] contracts::ContractError),
    #[error(transparent)]
    Store(#[from] store::StoreError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("background operation failed")]
    Join,
}

impl From<tokio::task::JoinError> for ApiError {
    fn from(_: tokio::task::JoinError) -> Self {
        Self::Join
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict => StatusCode::CONFLICT,
            Self::Gone => StatusCode::GONE,
            Self::UpgradeRequired => StatusCode::UPGRADE_REQUIRED,
            Self::EnrollmentPolicyContainsSecretReferences => StatusCode::BAD_REQUEST,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Contract(_) | Self::Json(_) => StatusCode::BAD_REQUEST,
            Self::Store(_)
            | Self::Io(_)
            | Self::Join
            | Self::MissingPublicBaseUrl
            | Self::MissingEnrollmentSecret
            | Self::Random => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, Json(json!({"error": status.as_u16()}))).into_response()
    }
}

#[derive(Debug, Error)]
enum ServerError {
    #[error(
        "usage: resticpal-server [serve <config> | maintain <config> <repository> | bootstrap-url <config> <enrollment> | hash-token | keygen]"
    )]
    Usage,
    #[error("token input cannot be empty")]
    EmptyToken,
    #[error("enrollment was not found")]
    EnrollmentNotFound,
    #[error("bootstrap token does not match the configured enrollment hash")]
    InvalidEnrollmentToken,
    #[error("public_base_url is required for bootstrap URLs")]
    MissingPublicBaseUrl,
    #[error("configured signing-key environment variable is missing")]
    MissingSigningKey,
    #[error("configured signing key is not a 32-byte base64url seed")]
    InvalidSigningKey,
    #[error("repository was not found")]
    RepositoryNotFound,
    #[error("restic maintenance failed")]
    MaintenanceFailed,
    #[error(transparent)]
    Config(#[from] config::ConfigError),
    #[error(transparent)]
    Store(#[from] store::StoreError),
    #[error(transparent)]
    Maintenance(#[from] maintenance::MaintenanceError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("operating-system random number generation failed")]
    Random,
    #[error(transparent)]
    Url(#[from] url::ParseError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, header};
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    use config::{DeviceConfig, EnrollmentConfig};
    use ed25519_dalek::{Signature, VerifyingKey};
    use hkdf::Hkdf;
    use sha2::Sha256;
    use tower::ServiceExt;
    use x25519_dalek::{PublicKey, StaticSecret};

    #[test]
    fn managed_policy_enrollment_respects_client_schema_boundaries() {
        for version in ["0.1.0", "1.0.6", "1.0.7", "1.0.8", "1.0.9"] {
            assert!(client_supports_managed_policy(version, 1));
        }
        assert!(!client_supports_managed_policy("1.0.6", 2));
        assert!(client_supports_managed_policy("1.0.7", 2));
        assert!(client_supports_managed_policy("1.0.8", 2));
        assert!(!client_supports_managed_policy("1.0.8", 3));
        assert!(client_supports_managed_policy("1.0.9", 3));
        assert!(client_supports_managed_policy("1.1.0", 3));
        assert!(!client_supports_managed_policy("1.0.9-preview", 3));
        assert!(!client_supports_managed_policy("1.0.9", 4));
    }

    #[tokio::test]
    async fn signed_manifest_and_status_round_trip_through_the_api() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let policy_path = temporary.path().join("policy.json");
        std::fs::write(
            &policy_path,
            br#"{"schema_version":2,"revision":"e2e-2","updates":{"automatic_install":{"value":true,"locked":true}}}"#,
        )
        .expect("write policy");
        let config = ServerConfig {
            listen: "127.0.0.1:0".parse().expect("listen address"),
            public_base_url: Some("http://127.0.0.1:9999/".to_owned()),
            database_path: temporary.path().join("state.db"),
            signing_key_env: "TEST_SIGNING_KEY".to_owned(),
            admin_token_sha256: auth::token_sha256(b"admin-token"),
            devices: vec![DeviceConfig {
                id: "laptop-1".to_owned(),
                token_sha256: Some(auth::token_sha256(b"device-token")),
                policy_path: policy_path.clone(),
                sequence: 7,
            }],
            enrollments: Vec::new(),
            repositories: Vec::new(),
        };
        let app = build_router(AppState {
            store: Store::open(&config.database_path).expect("store"),
            config: Arc::new(config),
            signing_key: Arc::new(SigningKey::from_bytes(&[7_u8; 32])),
        });

        let manifest_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/manifest/laptop-1")
                    .header(header::AUTHORIZATION, "Bearer device-token")
                    .body(Body::empty())
                    .expect("manifest request"),
            )
            .await
            .expect("manifest response");
        assert_eq!(manifest_response.status(), StatusCode::OK);
        let manifest: contracts::SignedManifestEnvelope = serde_json::from_slice(
            &to_bytes(manifest_response.into_body(), 2 * 1024 * 1024)
                .await
                .expect("manifest body"),
        )
        .expect("manifest envelope");
        assert_eq!(manifest.algorithm, "ed25519");
        let payload: contracts::ManifestPayload = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(&manifest.payload)
                .expect("manifest payload encoding"),
        )
        .expect("manifest payload");
        assert_eq!(payload.policy["schema_version"], 2);
        assert_eq!(
            payload.policy["updates"]["automatic_install"]["value"],
            true
        );
        assert_eq!(
            payload.policy["updates"]["automatic_install"]["locked"],
            true
        );

        let now = Utc::now();
        let report = json!({
            "schema_version": 1,
            "device_id": "laptop-1",
            "hostname": "E2E-LAPTOP",
            "app_version": "1.0.7",
            "architecture": "x86_64",
            "reported_at": now,
            "status": {
                "state": {"state": "idle"},
                "state_since": now,
                "last_attempt": null,
                "last_success": null,
                "next_deadline": null,
                "repository_display_name": "Primary",
                "repository_mode": "append_only",
                "managed_revision": "e2e-2"
            }
        });
        let report_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/status")
                    .header(header::AUTHORIZATION, "Bearer device-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&report).expect("report")))
                    .expect("status request"),
            )
            .await
            .expect("status response");
        assert_eq!(report_response.status(), StatusCode::NO_CONTENT);

        let stored_response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/devices/laptop-1/status")
                    .header(header::AUTHORIZATION, "Bearer admin-token")
                    .body(Body::empty())
                    .expect("stored status request"),
            )
            .await
            .expect("stored status response");
        assert_eq!(stored_response.status(), StatusCode::OK);
        let stored: Value = serde_json::from_slice(
            &to_bytes(stored_response.into_body(), 512 * 1024)
                .await
                .expect("stored status body"),
        )
        .expect("stored status");
        assert_eq!(stored["hostname"], "E2E-LAPTOP");
    }

    #[tokio::test]
    async fn one_time_enrollment_seals_a_device_token_and_activates_authentication() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let policy_path = temporary.path().join("policy.json");
        std::fs::write(
            &policy_path,
            br#"{"schema_version":2,"revision":"enrolled-2","updates":{"automatic_install":{"value":true,"locked":true}}}"#,
        )
        .expect("write policy");
        let config = ServerConfig {
            listen: "127.0.0.1:0".parse().expect("listen address"),
            public_base_url: Some("http://127.0.0.1:9999/".to_owned()),
            database_path: temporary.path().join("state.db"),
            signing_key_env: "TEST_SIGNING_KEY".to_owned(),
            admin_token_sha256: auth::token_sha256(b"admin-token"),
            devices: vec![DeviceConfig {
                id: "new-laptop".to_owned(),
                token_sha256: None,
                policy_path: policy_path.clone(),
                sequence: 3,
            }],
            enrollments: vec![EnrollmentConfig {
                id: "setup-1".to_owned(),
                device_id: "new-laptop".to_owned(),
                token_sha256: auth::token_sha256(b"one-time-token"),
                expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
                secret_env: Default::default(),
            }],
            repositories: Vec::new(),
        };
        let signing_key = SigningKey::from_bytes(&[17_u8; 32]);
        let app = build_router(AppState {
            store: Store::open(&config.database_path).expect("store"),
            config: Arc::new(config),
            signing_key: Arc::new(signing_key.clone()),
        });
        let device_private = StaticSecret::from([23_u8; 32]);
        let device_public = PublicKey::from(&device_private);
        let request_nonce = [29_u8; 32];
        let mut request_body = contracts::EnrollmentRequest {
            schema_version: contracts::SCHEMA_VERSION,
            device_public_key: URL_SAFE_NO_PAD.encode(device_public.as_bytes()),
            request_nonce: URL_SAFE_NO_PAD.encode(request_nonce),
            hostname: "NEW-LAPTOP".to_owned(),
            app_version: "1.0.6".to_owned(),
            architecture: "x86_64".to_owned(),
        };

        let unsupported_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/enroll/setup-1")
                    .header(header::AUTHORIZATION, "Bearer one-time-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&request_body).expect("unsupported request body"),
                    ))
                    .expect("unsupported enrollment request"),
            )
            .await
            .expect("unsupported enrollment response");
        assert_eq!(unsupported_response.status(), StatusCode::UPGRADE_REQUIRED);

        // v3 also gates the new restore contract before token consumption;
        // clients through v1.0.8 cannot deserialize its new policy member.
        request_body.app_version = "1.0.8".to_owned();
        std::fs::write(
            &policy_path,
            br#"{"schema_version":3,"revision":"enrolled-3","restore":{"enabled":{"value":true,"locked":true}}}"#,
        )
        .expect("write restore-enabled enrollment policy");
        let unsupported_restore_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/enroll/setup-1")
                    .header(header::AUTHORIZATION, "Bearer one-time-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&request_body)
                            .expect("unsupported restore request body"),
                    ))
                    .expect("unsupported restore enrollment request"),
            )
            .await
            .expect("unsupported restore enrollment response");
        assert_eq!(
            unsupported_restore_response.status(),
            StatusCode::UPGRADE_REQUIRED
        );

        // Capability rejection happens before the one-time enrollment is
        // consumed, so the upgraded client can use the same bootstrap URL.
        request_body.app_version = "1.0.7".to_owned();
        std::fs::write(
            &policy_path,
            br#"{"schema_version":2,"revision":"unsafe-enrollment","repository":{"secret_refs":{"value":{"RESTIC_PASSWORD":"client-local-reference"}}}}"#,
        )
        .expect("write unsafe enrollment policy");
        let unsafe_policy_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/enroll/setup-1")
                    .header(header::AUTHORIZATION, "Bearer one-time-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&request_body).expect("unsafe-policy request body"),
                    ))
                    .expect("unsafe-policy enrollment request"),
            )
            .await
            .expect("unsafe-policy enrollment response");
        assert_eq!(unsafe_policy_response.status(), StatusCode::BAD_REQUEST);

        // This compatibility failure is also pre-consumption. Repository
        // credentials are supplied only through the encrypted enrollment
        // bundle, never as client-local references in initial policy. The
        // restore-capable client can now consume the same one-time token and
        // receive both update and recovery policy in its signed v3 envelope.
        request_body.app_version = "1.0.9".to_owned();
        std::fs::write(
            &policy_path,
            br#"{"schema_version":3,"revision":"enrolled-3","updates":{"automatic_install":{"value":true,"locked":true}},"restore":{"enabled":{"value":true,"locked":true}}}"#,
        )
        .expect("write compatible restore-enabled enrollment policy");

        let enrollment_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/enroll/setup-1")
                    .header(header::AUTHORIZATION, "Bearer one-time-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&request_body).expect("request body"),
                    ))
                    .expect("enrollment request"),
            )
            .await
            .expect("enrollment response");
        assert_eq!(enrollment_response.status(), StatusCode::OK);
        let envelope: contracts::SignedEnrollmentEnvelope = serde_json::from_slice(
            &to_bytes(enrollment_response.into_body(), 2 * 1024 * 1024)
                .await
                .expect("enrollment body"),
        )
        .expect("enrollment envelope");
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(envelope.payload)
            .expect("payload encoding");
        VerifyingKey::from_bytes(&signing_key.verifying_key().to_bytes())
            .expect("verifying key")
            .verify_strict(
                &payload_bytes,
                &Signature::from_bytes(
                    &URL_SAFE_NO_PAD
                        .decode(envelope.signature)
                        .expect("signature encoding")
                        .try_into()
                        .expect("signature length"),
                ),
            )
            .expect("signed response");
        let payload: contracts::EnrollmentPayload =
            serde_json::from_slice(&payload_bytes).expect("enrollment payload");
        assert_eq!(payload.request_nonce, URL_SAFE_NO_PAD.encode(request_nonce));
        let initial_manifest: contracts::ManifestPayload = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(&payload.initial_manifest.payload)
                .expect("initial manifest payload encoding"),
        )
        .expect("initial restore-capable manifest");
        assert_eq!(initial_manifest.policy["schema_version"], 3);
        assert_eq!(initial_manifest.policy["restore"]["enabled"]["value"], true);
        assert_eq!(
            initial_manifest.policy["restore"]["enabled"]["locked"],
            true
        );
        let ephemeral_bytes: [u8; 32] = URL_SAFE_NO_PAD
            .decode(payload.secrets.ephemeral_public_key)
            .expect("ephemeral encoding")
            .try_into()
            .expect("ephemeral length");
        let ephemeral = PublicKey::from(ephemeral_bytes);
        let salt: [u8; 32] = URL_SAFE_NO_PAD
            .decode(payload.secrets.salt)
            .expect("salt encoding")
            .try_into()
            .expect("salt length");
        let nonce: [u8; 12] = URL_SAFE_NO_PAD
            .decode(payload.secrets.nonce)
            .expect("nonce encoding")
            .try_into()
            .expect("nonce length");
        let mut key = [0_u8; 32];
        Hkdf::<Sha256>::new(
            Some(&salt),
            device_private.diffie_hellman(&ephemeral).as_bytes(),
        )
        .expand(b"resticpal enrollment secret bundle v1", &mut key)
        .expect("key derivation");
        let plaintext = ChaCha20Poly1305::new((&key).into())
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &URL_SAFE_NO_PAD
                        .decode(payload.secrets.ciphertext)
                        .expect("ciphertext encoding"),
                    aad: b"new-laptop",
                },
            )
            .expect("decrypt secret bundle");
        let secrets: contracts::EnrollmentSecretBundle =
            serde_json::from_slice(&plaintext).expect("secret bundle");
        assert!(!secrets.status_token.is_empty());

        let now = Utc::now();
        let report = json!({
            "schema_version": 1,
            "device_id": "new-laptop",
            "hostname": "NEW-LAPTOP",
            "app_version": "0.1.0",
            "architecture": "x86_64",
            "reported_at": now,
            "status": {
                "state": {"state": "idle"},
                "state_since": now,
                "last_attempt": null,
                "last_success": null,
                "next_deadline": null,
                "repository_display_name": null,
                "repository_mode": "append_only",
                "managed_revision": "enrolled-3"
            }
        });
        let status_response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/status")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", secrets.status_token),
                    )
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&report).expect("report")))
                    .expect("status request"),
            )
            .await
            .expect("status response");
        assert_eq!(status_response.status(), StatusCode::NO_CONTENT);

        let replay = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/enroll/setup-1")
                    .header(header::AUTHORIZATION, "Bearer one-time-token")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&request_body).expect("request body"),
                    ))
                    .expect("replay request"),
            )
            .await
            .expect("replay response");
        assert_eq!(replay.status(), StatusCode::GONE);
    }
}
