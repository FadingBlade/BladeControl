# Agent ↔ Portal Protocol, version 1

Implemented in `internal/protocol`. Version 1 covers enrollment, connection, inventory, capability advertisement and metrics. Tasks, terminals and streaming output are **not part of version 1 yet**.

## Transport

* TLS 1.3 only. HTTP/2 required for the streaming endpoint.
* Enrollment: `POST /agent/v1/enroll` (JSON request/response). Authenticated by the single-use token; the client has already verified the portal identity.
* Connection: `POST /agent/v1/connect`. The client certificate is **required**; the stream stays open. Request and response bodies are newline-delimited JSON ("NDJSON"), one envelope per line, maximum **262 144 bytes** per line.

## Envelope

```json
{"v":1,"type":"heartbeat","id":"optional","ts":"2026-12-19T21:00:00Z","payload":{...}}
```

`v` must be `1`; unknown versions are rejected. `ts` is the sender's UTC time. Blank lines are ignored. Unknown message types receive an `error` message; malformed JSON or an oversize line closes the connection with `bye{reason:"protocol_error"}`.

## Messages

| Type | Direction | Purpose |
|---|---|---|
| `hello` | client→portal | First message. Must arrive within 10 s. |
| `hello_ack` | portal→client | Negotiated version, heartbeat interval, device ID. |
| `heartbeat` | client→portal | Metrics sample. |
| `error` | either | `{code, message}` non-fatal problem. |
| `bye` | either | Connection is closing; `reason` ∈ `revoked`, `replaced`, `unsupported_version`, `protocol_error`, `heartbeat_timeout`, `rate_limited`, `server_shutdown`. |

### hello

```json
{"client_version":"0.1.0","protocol_versions":[1],
 "capabilities":["inventory.basic","metrics.cpu","metrics.memory","metrics.disk","metrics.uptime","metrics.load","metrics.network"],
 "inventory":{"hostname":"srv1","os":"linux","platform":"Ubuntu 24.04.5 LTS","platform_version":"24.04",
   "kernel_version":"6.8.0","arch":"amd64","cpu_model":"Intel(R) Xeon(R)","cpu_cores":4,
   "memory_total_bytes":8388608000,"boot_time":"2026-12-19T20:00:00Z",
   "interfaces":[{"name":"eth0","mac":"02:00:00:00:00:01","mtu":1500,"addresses":["192.0.2.2/24"]}]}}
```

### hello_ack

```json
{"protocol_version":1,"server_time":"2026-12-19T21:00:00Z","heartbeat_interval_seconds":15,"device_id":"dev_…"}
```

### heartbeat

```json
{"seq":12,"collected_at":"2026-12-19T21:03:00Z",
 "metrics":{"cpu_percent":3.4,"memory_total_bytes":8388608000,"memory_used_bytes":500000000,
   "load_1":0.1,"load_5":0.2,"load_15":0.1,"uptime_seconds":4000,
   "disks":[{"mount":"/","filesystem":"ext4","total_bytes":270000000000,"used_bytes":13000000000}],
   "network":[{"name":"eth0","rx_bytes":1000,"tx_bytes":2000}]}}
```

Units: percent 0–100, bytes, seconds. Network counters are cumulative since boot. **A field that is absent means "not available on this device"** (for example CPU during the first second after the client starts, or load average on Windows); it is never sent as zero. A client only advertises a `metrics.*` capability if it can produce that data.

## Semantics

* **Heartbeat/reconnect:** the portal advertises the interval (default 15 s) and drops a connection that is silent for 3 intervals. The portal records receive time as the sample time. Clients reconnect with exponential backoff; reconnecting simply opens a new stream, and the portal closes the previous one (`replaced`).
* **Duplicates:** heartbeats with a `seq` not greater than the last accepted one are ignored.
* **Limits:** 256 KiB per message; at most 10 messages per second per connection; bounded string/array sizes (see `Validate` in the package). Violations close the connection.
* **Version negotiation:** the client lists supported versions; the portal picks `1` or replies `bye{unsupported_version}`.
* **Compatibility policy:** within version 1, new optional fields may be added; consumers ignore unknown fields in payloads. Any incompatible change increments `v`.
* **Authorization:** the portal re-checks on every connection that the device exists, is not revoked, and that the certificate serial is the device's current one.

## Enrollment

Request (`POST /agent/v1/enroll`, HTTPS, after the client verified the portal identity):

```json
{"token":"bct_…","csr":"<base64 DER PKCS#10>","name":"optional","hostname":"srv1","os":"linux","arch":"amd64",
 "client_version":"0.1.0","protocol_versions":[1]}
```

Success (`201`): `{"device_id","certificate_pem","ca_pem","certificate_expires_at","protocol_version","heartbeat_interval_seconds"}`.
Failure: `401 enrollment_denied` with one generic message for unknown/expired/used/revoked tokens (the specific reason goes only to the audit log), `400 bad_csr`/`unsupported_version`, `429 rate_limited`.

The CSR must carry an ECDSA P-256 or P-384 key; its subject is ignored. The issued certificate has `ExtKeyUsage=clientAuth`, CN = device ID.
