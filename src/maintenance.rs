use std::collections::BTreeMap;
use std::env;
use std::io::Read;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::config::RepositoryConfig;

const MAX_CAPTURE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct MaintenanceResult {
    pub succeeded: bool,
    pub code: String,
}

pub fn run(repository: &RepositoryConfig) -> Result<MaintenanceResult, MaintenanceError> {
    let mut command = Command::new(&repository.restic_path);
    command
        .env_clear()
        .arg("-r")
        .arg(&repository.url)
        .arg("--json");
    for (name, value) in safe_process_environment() {
        command.env(name, value);
    }
    for (name, source) in &repository.secret_env {
        let value =
            env::var_os(source).ok_or_else(|| MaintenanceError::MissingSecretEnvironment {
                name: source.clone(),
            })?;
        command.env(name, value);
    }
    for (name, value) in &repository.options {
        command.arg("-o").arg(format!("{name}={value}"));
    }
    command
        .arg("forget")
        .arg("--keep-within")
        .arg(&repository.keep_within)
        .arg("--prune");
    if let Some(size) = &repository.max_repack_size {
        command.arg("--max-repack-size").arg(size);
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let stdout = child.stdout.take().ok_or(MaintenanceError::MissingPipe)?;
    let stderr = child.stderr.take().ok_or(MaintenanceError::MissingPipe)?;
    let stdout_thread = thread::spawn(move || read_bounded(stdout));
    let stderr_thread = thread::spawn(move || read_bounded(stderr));
    let timeout = Duration::from_secs(repository.maintenance_timeout_seconds);
    let status = match wait_with_timeout(&mut child, timeout)? {
        Some(status) => status,
        None => {
            // A hung restic (stalled backend, stale lock) would otherwise keep
            // the job row active forever and block all future maintenance for
            // this repository. Kill it and record a stable timeout code.
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_thread.join();
            let _ = stderr_thread.join();
            return Ok(MaintenanceResult {
                succeeded: false,
                code: "restic_timeout".to_owned(),
            });
        }
    };
    let _stdout = stdout_thread
        .join()
        .map_err(|_| MaintenanceError::OutputThread)?;
    let stderr = stderr_thread
        .join()
        .map_err(|_| MaintenanceError::OutputThread)?;

    let code = if status.success() {
        "ok".to_owned()
    } else if stderr.is_empty() {
        format!("restic_exit_{}", status.code().unwrap_or(-1))
    } else {
        // The API and database receive only a stable code. Raw restic output is
        // intentionally not persisted because it may contain backend metadata.
        "restic_maintenance_failed".to_owned()
    };
    Ok(MaintenanceResult {
        succeeded: status.success(),
        code,
    })
}

/// Waits for the child to exit, returning `None` if `timeout` elapses first.
///
/// Restic has no built-in wall-clock limit, so a stalled backend or a stale
/// repository lock could otherwise block the job runner forever. Polling keeps
/// the dependency surface minimal; the interval is short relative to any real
/// maintenance run.
fn wait_with_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Result<Option<std::process::ExitStatus>, MaintenanceError> {
    const POLL_INTERVAL: Duration = Duration::from_millis(200);
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        thread::sleep(POLL_INTERVAL);
    }
}

fn safe_process_environment() -> BTreeMap<String, std::ffi::OsString> {
    let mut values = BTreeMap::new();
    for name in [
        "SystemRoot",
        "PATH",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "HOME",
        "TMPDIR",
    ] {
        if let Some(value) = env::var_os(name) {
            values.insert(name.to_owned(), value);
        }
    }
    values
}

fn read_bounded(mut reader: impl Read) -> Vec<u8> {
    let mut captured = Vec::new();
    let mut buffer = [0_u8; 8192];
    while let Ok(count) = reader.read(&mut buffer) {
        if count == 0 {
            break;
        }
        let remaining = MAX_CAPTURE_BYTES.saturating_sub(captured.len());
        captured.extend_from_slice(&buffer[..count.min(remaining)]);
    }
    captured
}

#[derive(Debug, Error)]
pub enum MaintenanceError {
    #[error("required server secret environment variable is missing: {name}")]
    MissingSecretEnvironment { name: String },
    #[error("restic process pipe could not be created")]
    MissingPipe,
    #[error("restic output reader failed")]
    OutputThread,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_environment_is_allowlisted() {
        let environment = safe_process_environment();
        assert!(environment.keys().all(|name| {
            [
                "SystemRoot",
                "PATH",
                "TEMP",
                "TMP",
                "USERPROFILE",
                "LOCALAPPDATA",
                "APPDATA",
                "HOME",
                "TMPDIR",
            ]
            .contains(&name.as_str())
        }));
    }
}
