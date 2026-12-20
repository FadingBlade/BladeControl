# Operations

## Data layout

```
<data>/
  setup-token          first-run only; deleted after owner creation
  pki/ca.crt, ca.key   portal identity (ca.key is SECRET)
  pki/server.crt/.key  server certificate (reissued automatically when --host changes)
  db/state.json        users, sessions, tokens, devices (hashes only for secrets)
  db/metrics.jsonl     recent metric samples (retention: 24h default)
  db/audit.jsonl       audit events (append-only, no automatic rotation yet)
```

Do not run two portal processes on one data directory (there is no file lock yet).

## Backup

The data directory is the entire state. **It contains the CA private key**, so protect and encrypt backups.

```bash
systemctl stop blade-control              # or stop the container
tar -C /var/lib -czf blade-backup-$(date +%F).tgz blade-control
systemctl start blade-control
```

`state.json` is always written atomically, so a copy taken while running is consistent, but a stopped portal (or a filesystem snapshot) is the safe default. Metrics are disposable; the audit log and `pki/` are not.

## Restore

```bash
systemctl stop blade-control
rm -rf /var/lib/blade-control && tar -C /var/lib -xzf blade-backup-YYYY-MM-DD.tgz
blade-server fingerprint --data /var/lib/blade-control      # must equal the fingerprint your clients pinned
systemctl start blade-control
```

Enrolled clients reconnect on their own. If a backup is older than some enrollments, devices enrolled after it are unknown to the restored portal and must be re-enrolled. Restore, identity preservation and client reconnection are exercised by `scripts/e2e.sh`.

## Lost portal identity (CA)

If `pki/` is lost and there is no backup, the portal creates a **new** identity. Clients refuse it (fingerprint mismatch, by design). Every device must `forget --yes` and be re-enrolled with new tokens. There is no way to recover the old identity.

## Lost administrator account

Stop the portal and run `blade-server reset-owner --data <dir> --yes`. This deletes all user accounts and sessions (devices, tokens and audit history are kept) and writes a new setup token; start the portal and complete setup again with that token. The reset is recorded in the audit log. This requires shell access to the host by design.

## Updates

Stop the portal, replace the binary, start it. `state.json` has a schema version; a newer file refuses to load in an older binary. Back up first. Protocol version 1 clients and portals interoperate within version 1. There is no automatic update mechanism and no update notification yet.

## Logs

The portal logs to standard error (structured `key=value`). Secrets are not logged, with one deliberate exception: the one-time **setup token** on first start. The client logs connection state and errors to standard error.

## Retention and deletion semantics

* Metrics older than the retention are dropped at startup and hourly; the file is compacted.
* Sessions expire after 24 h absolute / 2 h idle; expired sessions are purged hourly.
* Unused enrollment tokens are deleted 30 days after expiry; used tokens are kept as a record.
* Revoking a device keeps its record, audit trail and metrics (until retention) and blocks it permanently. Devices cannot yet be deleted from the portal.
* The audit log is not rotated or pruned.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Client: `PORTAL IDENTITY MISMATCH` | Wrong portal, portal identity was reset/restored from a different backup, or you are being impersonated. Verify with `blade-server fingerprint`. |
| Client: `portal certificate is not valid for "name"` | The name in `--portal` is not in the portal certificate. Restart the portal with `--host <name>`. |
| Client: `enrollment_denied` | Token unknown, expired, revoked or already used. Check the audit log (`device.enroll`, outcome `denied`, detail) and make a new token. |
| Client exits with code 3 | The device was revoked. Re-enroll with a new token. |
| Client: `device certificate has expired` | One-year certificates are not auto-renewed yet. `forget --yes` and re-enroll. |
| Device shows *Offline* | No live connection: client stopped, network/DNS/firewall to the portal, or the portal restarted and the client is backing off (up to 60 s). |
| Metrics marked *stale* | Device is offline or no heartbeat for 3 intervals; values are the last ones received. |
| Portal refuses to start: `state.json is corrupt` | It will not overwrite damaged state. Restore from backup. |
| Locked out: `429 rate_limited` | Wait for the lockout (15 min) or restart the portal (limits are in memory). |
