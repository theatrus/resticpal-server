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
use contracts::{DeviceStatusReport, sign_policy};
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

async fn manifest(
    State(state): State<AppState>,
    AxumPath(device_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<contracts::SignedManifestEnvelope>, ApiError> {
    let device = state.config.device(&device_id).ok_or(ApiError::NotFound)?;
    if !auth::bearer_matches(&headers, &device.token_sha256) {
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
    let device = state
        .config
        .device(&report.device_id)
        .ok_or(ApiError::Unauthorized)?;
    if !auth::bearer_matches(&headers, &device.token_sha256) {
        return Err(ApiError::Unauthorized);
    }
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || store.record_status(&report)).await??;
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
    #[error("payload exceeds the size limit")]
    PayloadTooLarge,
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
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Contract(_) | Self::Json(_) => StatusCode::BAD_REQUEST,
            Self::Store(_) | Self::Io(_) | Self::Join => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, Json(json!({"error": status.as_u16()}))).into_response()
    }
}

#[derive(Debug, Error)]
enum ServerError {
    #[error(
        "usage: resticpal-server [serve <config> | maintain <config> <repository> | hash-token | keygen]"
    )]
    Usage,
    #[error("token input cannot be empty")]
    EmptyToken,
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, header};
    use config::DeviceConfig;
    use tower::ServiceExt;

    #[tokio::test]
    async fn signed_manifest_and_status_round_trip_through_the_api() {
        let temporary = tempfile::tempdir().expect("tempdir");
        let policy_path = temporary.path().join("policy.json");
        std::fs::write(&policy_path, br#"{"schema_version":1,"revision":"e2e-1"}"#)
            .expect("write policy");
        let config = ServerConfig {
            listen: "127.0.0.1:0".parse().expect("listen address"),
            database_path: temporary.path().join("state.db"),
            signing_key_env: "TEST_SIGNING_KEY".to_owned(),
            admin_token_sha256: auth::token_sha256(b"admin-token"),
            devices: vec![DeviceConfig {
                id: "laptop-1".to_owned(),
                token_sha256: auth::token_sha256(b"device-token"),
                policy_path,
                sequence: 7,
            }],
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

        let now = Utc::now();
        let report = json!({
            "schema_version": 1,
            "device_id": "laptop-1",
            "hostname": "E2E-LAPTOP",
            "app_version": "0.1.0",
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
                "managed_revision": "e2e-1"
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
}
