# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/); versions follow [SemVer](https://semver.org/) once releases begin.

## [Unreleased] — milestone 1 vertical slice

### Added
- Portal (`blade-server`): first-run owner setup, login/sessions/CSRF, audit log, device and token management API, embedded web UI (Overview, Devices, device detail, Audit log, Add device).
- Portal identity: private CA, TLS 1.3, SHA-256 fingerprint pinning.
- Client (`blade-client`): `enroll`, `run`, `status`, `forget`; per-device keys and certificates, mutual TLS, heartbeats with real inventory/metrics (Linux; Windows untested), reconnect with backoff, revocation handling.
- Protocol v1 (NDJSON over an HTTP/2 stream), documented in `docs/PROTOCOL.md`.
- File-backed store behind a `Store` interface; metrics retention; atomic persistence.
- `scripts/e2e.sh` real-binary end-to-end test; unit and integration tests; CI workflow; Makefile with reproducible `dist` builds and checksums; Dockerfile and compose file (untested).
- Documentation set and threat model.
- AGPL-3.0 license.

### Known limitations
See [docs/ROADMAP.md](docs/ROADMAP.md). Monitoring and inventory only; no remote administration yet.
