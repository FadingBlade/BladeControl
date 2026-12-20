# Roadmap and implementation status

Status legend: **Done** = implemented and covered by automated tests. **Partial** = works with stated gaps. **Planned** = not started. Statements here describe the code as it is today.

## Milestone 0 — Foundation

| Item | Status |
|---|---|
| Architecture, protocol v1, device model v1, threat model | Done (see docs; threat model in SECURITY.md) |
| Repository, CI workflow, build/dist, docs set | Done (CI workflow written; it runs on GitHub, not yet observed running) |
| License decision | Done: AGPL-3.0, matching BladeCNet. Note: the original brief also asked for *restrictions*; the AGPL cannot add field-of-use restrictions. Revisit before any public release if that still matters. |
| Trademark/brand policy | Placeholder only ([TRADEMARKS.md](../TRADEMARKS.md)); needs the owner's decisions |

## Milestone 1 — Portal foundation

| Item | Status |
|---|---|
| Backend + embedded UI, first-run owner setup, login, sessions, CSRF, rate limiting, audit log | Done |
| Health checks and startup diagnostics | Done (`/healthz`, `healthcheck`, logs) |
| Database with migrations | **Partial**: versioned file store behind the `Store` interface. **SQLite is planned**; it was not used because third-party modules could not be downloaded in the build environment. No migration framework yet (only a schema-version guard). |
| Password hashing | **Partial**: PBKDF2-SHA256 (600k). Argon2id planned (needs `golang.org/x/crypto`). |

## Milestone 2 — Enrollment and connection

| Item | Status |
|---|---|
| Single-use/expiring/revocable tokens, pinned portal identity, per-device certs, mTLS | Done |
| Linux client | Done (tested) |
| Windows client | **Partial**: compiles and vets; **never run on Windows**. No Windows service/installer. |
| Heartbeat, reconnect with backoff, revocation, restart persistence | Done |
| Transport | HTTP/2 streaming over mTLS (stdlib). WebSocket not used. |
| Device certificate rotation / renewal | **Planned** (certificates last 1 year; then re-enroll) |
| Re-enrollment of a device record (keep history), device deletion | Planned |
| Update channel, compatibility enforcement, signed releases | Planned |

## Milestone 3 — Monitoring and discovery

| Item | Status |
|---|---|
| CPU, memory, disk, network counters, uptime, load, inventory, capabilities, device detail page, stale indicators | Done on Linux; Partial on Windows (no load/network; untested) |
| Near-real-time UI | Partial: polling every 5 s (no push) |
| Charts / long-term history | Partial: 1-hour sparklines for CPU and memory; retention 24 h |
| Local service/Docker detection, network discovery | Planned |

## Milestones 4–8 — Not started

Remote terminal, file/process/service management, task engine with history, permission enforcement beyond the single owner; Docker management; gateways, SNMP, SSH; organizations/teams/groups and granular roles; installers, Windows portal, macOS client, PostgreSQL, update automation. None of these exist; no UI or API pretends otherwise.

## Known gaps worth fixing early

* Docker image and compose file are unbuilt/untested (no Docker daemon in the dev sandbox).
* No file lock to stop two portals sharing one data directory.
* Audit log has no rotation, export or tamper evidence.
* CA key unencrypted at rest (file mode only).
* No 2FA, password change/reset UI, or user management.
* Rate limiters are in-memory.
* The web UI has no automated tests.
* GitHub Actions versions are pinned by tag, not commit SHA.
