# Development

Requirements: Go 1.24+, `make`; for `scripts/e2e.sh` also `curl`, `jq`, `tar`. The project currently uses **only the Go standard library** (no third-party modules), so `go build` needs no network access.

```bash
make fmt vet test      # gofmt check, go vet, go test -race ./...
make e2e               # builds the real binaries and runs scripts/e2e.sh
make build             # bin/blade-server, bin/blade-client
make dist              # cross-compiled artifacts + SHA256SUMS in dist/
```

Run a local portal: `go run ./cmd/blade-server serve --data /tmp/bc --listen 127.0.0.1:8443 --host 127.0.0.1`.

## Layout

```
cmd/blade-server, cmd/blade-client   entry points
internal/server    portal: HTTP API, agent endpoints, hub        internal/client   enrollment + run loop
internal/store     Store interface + FileStore                   internal/pki      CA, certs, fingerprints
internal/protocol  wire messages and validation                  internal/auth     passwords, tokens, rate limiter
internal/metrics   Linux/Windows collectors                      internal/web      embedded UI (static/)
scripts/e2e.sh     real-binary end-to-end test                    deployments/      compose file
```

## Tests

* `internal/server/integration_test.go` starts real portals and real clients in-process (TLS, HTTP/2, certificates) and covers setup, auth, CSRF, rate limits, token rules, pinning, impersonation, reconnect, revocation, persistence, audit. `TestAgentConnectionIsStable` takes ~14 s (`-short` skips it).
* Package tests cover crypto/PKI, passwords and limiter, protocol parsing/limits, store atomicity and retention, metrics.
* `scripts/e2e.sh` exercises the shipped binaries, including portal outage and restart, backup/restore and owner reset.
* The UI has no automated tests yet; it was checked manually in Chromium (setup, add-device, device pages, phone width, CSP/console errors).
* Windows: only `GOOS=windows go vet/build` is verified in CI-like checks.

## Conventions

* Server-side authorization for every API route; new browser routes must be registered through `s.authed`.
* Never log or audit secrets. Validate all client-supplied data at the boundary (`protocol.*.Validate`).
* Anything the UI shows must come from real data; if a platform cannot measure something, omit it (never send zero) and do not advertise the capability.
* Update the docs and `docs/ROADMAP.md` in the same change as the behaviour.

## Release process (current)

Tag `vX.Y.Z`, run CI, `make dist VERSION=vX.Y.Z`, publish `dist/*` and `SHA256SUMS` on GitHub Releases, update `CHANGELOG.md`. Artifact signing and automated releases are not set up yet.
