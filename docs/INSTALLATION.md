# Installation

Platform support in this version: the portal is tested on **Linux**; the client is tested on **Linux** and cross-compiles for **Windows** (not yet run on Windows). Docker files exist but have **not been built or tested**. There are no installers or packages yet; you copy a binary and run it.

## Get the binaries

From source (Go 1.24+): `make build` → `bin/blade-server`, `bin/blade-client`.
Release-style artifacts for linux/amd64, linux/arm64 and windows/amd64 with `SHA256SUMS`: `make dist` → `dist/`. Verify with `cd dist && sha256sum -c SHA256SUMS`. (Signed releases are not set up yet.)

## Portal

```bash
blade-server serve --data /var/lib/blade-control \
    --host portal.example.com --host 192.168.1.10 --listen :8443
```

| Flag / env | Meaning |
|---|---|
| `--data` / `BLADE_DATA_DIR` | Data directory (default `./data`). Holds the CA key: protect and back it up. |
| `--host` / `BLADE_HOSTS` | Names/IPs for the portal certificate; repeatable or comma-separated. **Must match the address clients use.** Without it only `localhost` is valid. Changing it reissues the server certificate on next start; the identity (CA fingerprint) does not change. |
| `--listen` / `BLADE_LISTEN` | Listen address, default `:8443`. |
| `--retention` | Metrics retention, default `24h`. |

On first start the portal creates its identity and prints a **setup token**. Open `https://<host>:8443`, enter the token, and create the owner account (12+ character password). The setup token is then deleted.

Your browser will not trust the portal's private CA by default. Either accept the warning after comparing `blade-server fingerprint --data …` with the page's certificate, or import `<data>/pki/ca.crt` into your OS/browser trust store.

Health check: `GET /healthz`, or `blade-server healthcheck --data … --addr 127.0.0.1:8443`.

### Run as a service (example, untested)

```ini
# /etc/systemd/system/blade-control.service
[Unit]
Description=Blade Control portal
After=network-online.target
[Service]
User=blade
ExecStart=/usr/local/bin/blade-server serve --data /var/lib/blade-control --host portal.example.com
Restart=on-failure
StateDirectory=blade-control
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/blade-control
[Install]
WantedBy=multi-user.target
```

### Docker (untested)

```bash
BLADE_HOSTS=portal.example.com,192.168.1.10 docker compose -f deployments/docker-compose.yml up -d --build
docker compose -f deployments/docker-compose.yml logs blade-server | grep -i "setup token"
```

Data lives in the `blade-data` volume. The compose file does not mount the Docker socket (the product does not use it yet).

## Client

1. In the portal choose **Add device**, pick a token lifetime, and **Generate token**. The dialog shows the exact command, including the pinned portal fingerprint. The token is shown once.
2. On the target machine run the command:

   ```bash
   blade-client enroll --portal https://portal.example.com:8443 --token bct_… --fingerprint sha256:…
   blade-client run
   ```
   Windows (PowerShell): `.\blade-client.exe enroll …` then `.\blade-client.exe run`.

   Without `--fingerprint`, the client shows the fingerprint and asks you to type `yes`; it sends nothing before that. `BLADE_ENROLL_TOKEN` and `BLADE_PORTAL_FINGERPRINT` environment variables can replace the flags (useful for unattended installs; the values must be supplied explicitly, nothing is defaulted).
3. The device appears in the portal. `blade-client status` shows the local identity.

State directory (`--dir` / `BLADE_CLIENT_DIR`): `/var/lib/blade-control-client` (root), `~/.config/blade-control-client` (user) or `%ProgramData%\BladeControl\Client` (Windows). It contains the device key (mode 0600), device certificate, pinned CA and a small config file.

`blade-client run` stays in the foreground; run it under systemd, a Windows service wrapper, or similar. **Service installers are not provided yet.** It needs no root/Administrator rights and opens no listening ports. It exits with code 3 if the portal reports the device revoked, and does not retry.

### Uninstall / remove a device

1. In the portal open the device → **Revoke device** (permanent; the machine can never reconnect with its old identity).
2. On the machine: stop the client, then `blade-client forget --yes`, and delete the binary. `forget` removes the key, certificate and config.

### Re-enrolling

Enrolling an already-enrolled machine is refused. Run `forget --yes` first, generate a new token and enroll again; the portal creates a new device record. This is also the procedure if a client certificate expires (one year; automatic rotation is not implemented yet).

## Network requirements

Clients need outbound TCP to the portal's host/port; the portal needs no inbound access to clients. For remote/offsite devices the portal must be reachable from them: port-forward or expose the portal port, or put both on a VPN (Tailscale/WireGuard are compatible but not required or integrated). Use a DNS name that stays valid and list it in `--host`. Do not put a TLS-terminating proxy in front (see [SECURITY.md](../SECURITY.md)).
