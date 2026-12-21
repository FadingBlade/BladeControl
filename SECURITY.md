# Security

Blade Control is early-stage software that has **not been independently audited**. TLS and certificates are necessary, not sufficient; this document describes what is and is not protected today. Do not expose a portal to the public internet without reading the threat model and residual risks below.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** using GitHub's *"Report a vulnerability"* button on the repository's **Security** tab (private vulnerability reporting). Do not open a public issue for security problems. Include the version, steps to reproduce, and impact.

> **Repository owner action required:** private vulnerability reporting must be enabled in *Settings → Code security*. Until it is, add a contact address here. No contact address has been invented in this file.

## Secure deployment guidance (current version)

* Run the portal on a trusted network or behind a firewall/VPN. It is not hardened for direct internet exposure.
* **Do not terminate TLS in a reverse proxy in front of the portal.** Agents use mutual TLS and the portal must see the client certificate. If you need a proxy, use TCP pass-through (SNI/stream) only.
* Set `--host` to exactly the names/IPs clients use. Clients refuse names not in the certificate.
* Protect the data directory (`chmod 700`, already set by the portal). It contains the **CA private key**: anyone who has it can mint device certificates. Back it up encrypted.
* Always pass `--fingerprint` when enrolling (the *Add device* dialog does this for you). Typing `yes` at the prompt is only safe if you compared the fingerprint through another channel.
* Keep enrollment-token lifetimes short. Revoke unused tokens.
* The setup token is printed in the portal log and stored in `data/setup-token` until the owner is created. Complete setup immediately after first start; anyone who can reach the portal and read that token can become owner.
* Run `blade-client` as an unprivileged user where possible. In this version it performs no privileged operations.

## What is implemented

| Control | Implementation |
|---|---|
| Transport | TLS 1.3 minimum; ECDSA P-256 keys; Go standard-library crypto only (no custom cryptography) |
| Portal identity | Private CA; clients pin its SHA-256 fingerprint; mismatch aborts before the token is sent; stored CA is re-checked against the pin on every start |
| Device identity | Per-device key generated on the device (never transmitted); per-device certificate; mutual TLS; portal also checks cert serial and revocation state on every connection |
| Enrollment tokens | 256-bit random, stored only as SHA-256, single-use (atomic consume), expiring (≤24 h), revocable, one generic error for all failure reasons, rate limited |
| Passwords | PBKDF2-HMAC-SHA256, 600 000 iterations, per-user salt, constant-time compare; dummy verification for unknown users; 12-character minimum |
| Sessions | 256-bit random cookie (stored hashed), `HttpOnly; Secure; SameSite=Strict`, 24 h absolute and 2 h idle expiry, logout deletes server-side |
| CSRF | Per-session token required on all state-changing requests, plus `Origin` check |
| Brute force | Login: 5 failures / 15 min per username and 20 / 15 min per IP; enrollment and setup rate limited |
| Web hardening | Strict CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, HSTS header, `no-store` on API responses, no `innerHTML` in the UI |
| Input handling | JSON bodies size-limited and strictly decoded; protocol messages size-, count- and range-validated; control characters stripped from stored labels |
| Audit | Setup, login success/failure, logout, token create/revoke, enrollment (incl. denials), device revoke, denied agent connections, CSRF blocks. Records actor, action, target, outcome, time, request ID, client IP. Passwords, tokens and keys are never written. |
| Secrets on disk | Passwords and tokens hashed; private keys mode `0600` (POSIX) |

Verified by automated tests (`go test ./...` and `scripts/e2e.sh`): token single-use under 30-way concurrency, expiry, revocation, wrong-fingerprint rejection, impersonating portal rejection, CSRF/Origin enforcement, unauthenticated access denied on every API route, rate limiting, revoked-device lockout, restart persistence, refusal to start on a corrupt state file.

## Threat model

| Threat | Mitigations today | Residual risk / not yet done |
|---|---|---|
| **Portal impersonation** (attacker redirects a client to a rogue portal) | Fingerprint pinning before the token is sent; post-enrollment the client trusts only the pinned CA; tests cover a rogue portal | If the user confirms a fingerprint without verifying it, or enrolls over an already-compromised channel, trust is misplaced. There is no re-enrollment flow for a *legitimately* changed portal identity beyond `forget` + new token. |
| **Stolen enrollment token** | Short-lived, single-use, hashed at rest, revocable; useless without also completing the fingerprint check on a client | An attacker who obtains a live token *and* can reach the portal can enroll a rogue device until it expires/is revoked. Enrollment is visible in the audit log and the device list. |
| **Compromised client / stolen device key** | Per-device identity, so one device can be revoked without affecting others; revocation takes effect immediately and is enforced on reconnect | There is no remote rotation of a device certificate (1-year lifetime, then re-enroll). The key is a plain `0600` file, not hardware-backed. In this version a compromised client can only *report* data; it cannot receive commands because none exist yet. |
| **Compromised portal** | Clients cannot be made to run anything (no command channel exists yet) | When remote administration is added, a compromised portal will be able to act on every managed device. That is inherent in the design and will need strong host hardening, audit export and per-device local policy (planned). The CA key and all data are on the portal host. |
| **Account lockout abuse** | Lockout is per username and per IP | An attacker who knows the owner's username can keep that account locked (5 failures / 15 min) — a deliberate availability-for-security trade-off; `reset-owner` on the host recovers access. |
| **Malicious or compromised administrator** | All admin actions are audited; revocations and token operations require an authenticated session + CSRF | Only one role (owner) exists; there is no separation of duties, no 2FA, and the audit log is an append-only file that an administrator with host access could alter. |
| **Credential leakage** | Secrets hashed or `0600`; logs and audit omit secrets | The setup token is logged by design on first start. The CA key is not encrypted at rest. Backups contain the CA key. |
| **Unauthorized lateral movement** | The agent exposes no listening port and no command execution | Not applicable until remote administration/gateways exist; those require their own review before release. |
| **Gateway compromise / malicious integration / remote terminal abuse** | — | **Not implemented.** Must be modelled and reviewed before those features ship. |
| **Denial of service** | Request, message and header limits; rate limits; per-connection message limit | In-memory rate limits reset on restart; single-process file store; no global connection cap. |

Known limitations that affect security are tracked in [docs/ROADMAP.md](docs/ROADMAP.md).
