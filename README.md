<p align="center">
  <img src="assets/resticpal-logo.png" alt="resticpal server" width="180">
</p>

<h1 align="center">resticpal-server</h1>

<p align="center">A small control plane and protected maintenance host for resticpal fleets.</p>

resticpal-server gives append-only backup clients the parts they deliberately should not have: a trusted policy-signing key, a private view of device health, and full-access repository credentials for retention and pruning.

It is optional. A resticpal PC can run standalone or fetch an unsigned manifest from any ordinary HTTP/HTTPS file server without ever reporting status. This service is for deployments that want independently signed policy, authenticated status, and centralized repository maintenance.

## What this first slice does

- Serves a fresh Ed25519-signed policy envelope for each authenticated device
- Consumes time-limited, one-time enrollment URLs and seals new device tokens and repository credentials to an ephemeral X25519 exchange
- Accepts bounded, privacy-limited status reports and keeps only the newest report per device in SQLite
- Lets an administrator query current device status without exposing that API to clients
- Queues one maintenance job per repository and reports its sanitized outcome
- Runs an allowlisted `restic forget --keep-within … --prune` command with separate server-only credentials
- Clears the child environment and maps only explicitly configured secret variables into restic
- Stores device and administrator tokens only as SHA-256 digests in configuration or SQLite

TLS is expected to terminate at a reverse proxy. Bind to loopback or a private interface unless an authenticated TLS proxy is in front of the service.

## Why maintenance belongs here

An append-only client cannot delete or overwrite repository objects, so malware on that PC cannot simply prune every good snapshot. `forget` and `prune` require full read/write/delete access; those credentials belong on a separate, better-protected host.

restic's append-only guidance also recommends time-window retention because an untrusted client can create misleading snapshots. Every server-managed repository therefore requires `keep_within`, and the runner does not accept arbitrary restic subcommands from API requests.

## Configure

Copy `resticpal-server.example.toml` to a protected local configuration file. Create an Ed25519 key:

```powershell
cargo run -- keygen
```

Store the printed private value in the environment named by `signing_key_env`; distribute only the public value to enrolled clients. Generate device and administrator token hashes without putting the token on the command line:

```powershell
'a long random token' | cargo run -- hash-token
```

Replace every all-zero token hash in the example before starting the server; those placeholders intentionally authenticate nothing.

Each device policy file contains the same typed `ManagedPolicy` object consumed by resticpal. Increment that device's numeric `sequence` whenever policy changes; clients reject a lower sequence as a rollback.

For an enrolled device, omit `devices.token_sha256` and add an `[[enrollments]]` record that points to it. Generate a separate random one-time token, store only its hash in configuration, then create the URL without putting that token in the process command line:

```powershell
'the matching one-time token' | cargo run -- bootstrap-url .\resticpal-server.local.toml example-laptop-setup-1
```

The printed URL keeps the token and pinned Ed25519 public key in its fragment. Paste it into resticpal Settings, or pass it to the MSI as the hidden `RESTICPAL_BOOTSTRAP_URL` property. Settings is preferred: a command-line MSI property can still appear in process listings or shell history even though Windows Installer suppresses the hidden property's value in its own log. A successful enrollment rotates the device bearer token, stores only its hash in SQLite, and permanently consumes that enrollment ID. During rotation, the previous token remains valid until the newly enrolled client successfully reports status, preventing a failed local commit from immediately locking out the device. Create a new enrollment ID for each later rotation.

Repository secrets are indirect. For example:

```toml
[repositories.secret_env]
RESTIC_PASSWORD = "RESTICPAL_PRIMARY_RESTIC_PASSWORD"
AWS_ACCESS_KEY_ID = "RESTICPAL_PRIMARY_AWS_ACCESS_KEY_ID"
AWS_SECRET_ACCESS_KEY = "RESTICPAL_PRIMARY_AWS_SECRET_ACCESS_KEY"
```

The left side is passed to restic. The right side names an environment variable available only to the server process. No secret value is returned by an API or written to SQLite.

## Run

```powershell
cargo run -- serve .\resticpal-server.local.toml
```

Available endpoints:

- `GET /healthz`
- `POST /v1/enroll/{enrollment_id}` — one-time bootstrap bearer token
- `GET /v1/manifest/{device_id}` — device bearer token
- `POST /v1/status` — device bearer token
- `GET /v1/devices/{device_id}/status` — administrator bearer token
- `POST /v1/repositories/{repository_id}/maintenance` — administrator bearer token
- `GET /v1/maintenance/{job_id}` — administrator bearer token

Maintenance can also run directly from a scheduler without exposing the administrative HTTP endpoint:

```powershell
cargo run -- maintain .\resticpal-server.local.toml primary
```

## Validate

```powershell
cargo fmt --all -- --check
cargo test
cargo clippy --all-targets -- -D warnings
```

Exercise the real maintenance boundary against a disposable local restic repository. The script downloads and verifies the pinned restic 0.19.1 binary when `-ResticPath` is omitted, creates expired, retention-boundary, and current snapshots, runs the production server maintenance builder, verifies retention and prune, checks the repository, and removes only its unique temporary directory:

```powershell
.\scripts\Test-LocalMaintenance.ps1
```

## Security boundary

This is an early alpha implementation. Put its configuration, signing seed, token source, SQLite database, restic cache, and repository credentials behind operating-system access controls. Do not expose the current cleartext listener directly to the internet. Rate limits, audit retention, maintenance timeouts, and production service/container packaging remain upcoming work.

Enrollment responses are signed with the descriptor-pinned Ed25519 key and expire after ten minutes. Secret bundles use X25519, HKDF-SHA-256, and ChaCha20-Poly1305. Bootstrap tokens are accepted once, redirect following is disabled by the client, and non-loopback enrollment requires HTTPS.

Status contracts intentionally exclude source paths, filenames, repository URLs, credentials, raw restic output, and full errors. Maintenance results stored through the API are stable codes rather than captured console output.

## License

BSD 2-Clause. Copyright (c) 2026 Yann Ramin. See [LICENSE](LICENSE).
