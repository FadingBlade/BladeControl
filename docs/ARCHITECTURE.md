# Architecture

This document describes what is **implemented** in the current version. Planned components are listed in [ROADMAP.md](ROADMAP.md).

```
 Browser ──HTTPS (cookie session + CSRF)──┐
                                          ▼
                                 ┌─────────────────┐        data/
 blade-client ──mTLS, HTTP/2 ───►│  blade-server   │──────► pki/  (CA, server cert)
 (outbound only)  stream         │  portal         │        db/   (state.json, metrics.jsonl, audit.jsonl)
                                 └─────────────────┘
```

## Components

**Portal (`cmd/blade-server`, `internal/server`)** serves the embedded web UI, the browser API (`/api/v1/*`), and the agent endpoints (`/agent/v1/*`) on one TLS 1.3 listener. It owns the portal identity: a private ECDSA P-256 certificate authority whose SHA-256 fingerprint *is* the portal's identity, plus a server certificate signed by that CA for the host names/IPs given with `--host`.

**Client (`cmd/blade-client`, `internal/client`)** enrolls once, stores its identity (device key, device certificate, pinned portal CA) in a local state directory, then keeps one outbound connection open, sending a heartbeat with real metrics. It needs no inbound port and (in this version) no elevated privileges.

**Store (`internal/store`)** is an interface plus a file-backed implementation (see "Storage" below).

**Supporting packages:** `pki` (CA, certificates, fingerprints), `auth` (password hashing, token helpers, rate limiter), `protocol` (wire messages and validation), `metrics` (Linux/Windows collectors), `web` (embedded UI), `fsutil` (atomic file writes).

## Trust model

1. The administrator starts the portal. It creates its CA and server certificate.
2. *Add device* generates a single-use token and shows the CA **fingerprint**.
3. The client connects with TLS 1.3, receives the server's chain, and checks that (a) the chain is internally valid for the host in the URL and (b) its self-signed CA's fingerprint equals the pinned one (or the user typed `yes` after seeing it). **Only then is the token sent.** A mismatch aborts the handshake.
4. The client generates its key locally and sends a CSR. The portal issues a client certificate (CN = portal-assigned device ID; the CSR's own subject is ignored) valid for one year.
5. Afterwards the client trusts *only* the pinned CA and authenticates with its certificate (mutual TLS). The portal additionally checks that the certificate serial is the device's current one and that the device is not revoked.

## Agent connection lifecycle

`POST /agent/v1/connect` over HTTP/2 is held open as a bidirectional stream of newline-delimited JSON ([PROTOCOL.md](PROTOCOL.md)). The client sends `hello` (inventory, capabilities), receives `hello_ack`, then sends `heartbeat` messages. The portal enforces a 3× heartbeat-interval timeout, a message-rate limit, a 256 KiB message limit, and replaces older connections of the same device. On revocation or shutdown the portal sends `bye` and closes the stream. The client reconnects with jittered exponential backoff (1 s → 60 s) unless told it was revoked.

## Device states

* **enrolled** and **connected** (live stream) / **offline** (enrolled, no stream) / **revoked**.
* Metrics are shown as **stale** when the device is not connected or no heartbeat arrived within 3 intervals. Last-seen is always shown.
* "Discovered" and "managed" states from the product spec do not exist yet because there is no discovery or management in this version.

## Storage

`FileStore` keeps entities in memory and persists them to `db/state.json` with an atomic write-fsync-rename; metrics and audit events are append-only JSON-lines files. Security-sensitive mutations (owner creation, token consumption + device creation, revocation) happen under one lock and are persisted before they are reported as successful. Runtime-only data (last-seen, latest metrics) is flushed every 30 s and on shutdown, so a hard crash can lose up to 30 s of last-seen data but never an enrollment or a revocation.

The data-access layer is the `store.Store` interface so that SQLite/PostgreSQL implementations can be added without touching business logic. **This is a deliberate interim choice:** the build environment for this milestone could not download third-party Go modules, so the SQLite driver recommended in the specification was not available. The file store is single-process (do not run two portals on one data directory) and is suitable for small installations only.

## Web UI

Plain HTML/CSS/JavaScript embedded in the binary, no build step, no third-party code. A strict Content-Security-Policy (`default-src 'none'; script-src 'self'; style-src 'self'; ...`) is sent with every response; the UI never uses `innerHTML` or inline handlers.
