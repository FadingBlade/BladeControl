# Blade Control

<div align="center">

**FADING BLADE · SOFTWARE**

[Organization](https://github.com/FadingBlade) · [Repository](https://github.com/FadingBlade/BladeControl) · [Report an issue](https://github.com/FadingBlade/BladeControl/issues)

</div>

---

<div align="center">

**FADING BLADE · SOFTWARE**

[Organization](https://github.com/FadingBlade) · [Repository](https://github.com/FadingBlade/BladeControl) · [Report an issue](https://github.com/FadingBlade/BladeControl/issues)

</div>

---

**Self-hosted, agent-based infrastructure management by Fading Blade.**

Install one portal, enroll lightweight clients on your computers and servers, and see them all from one web interface. There is no Fading Blade cloud, account, relay, license server, or telemetry: you run the portal, and clients connect outbound to the portal *you* choose, after verifying its identity.

> **Status: early development (milestone 1, "vertical slice").** Blade Control is **monitoring and inventory only** right now. Remote terminal, file, service, process and container management, gateways, SNMP/SSH, and multi-user permissions are **not implemented yet**; see [ROADMAP.md](docs/ROADMAP.md) for exactly what works and what is planned. Nothing in the UI is mocked: every number comes from a real enrolled client.

## What works today

| Area | Status |
|---|---|
| Portal with first-run owner setup, login, sessions, audit log | Working |
| Portal identity (own CA), TLS 1.3, fingerprint pinning by clients | Working |
| Single-use, expiring, revocable enrollment tokens | Working |
| Per-device certificates (key generated on the device), mutual TLS | Working |
| Outbound persistent connection, heartbeats, reconnect with backoff | Working |
| Real inventory + metrics (CPU, memory, disk, uptime, load, network) | Working on Linux; Windows builds but is **untested on real Windows** |
| Device revocation (disconnects immediately, cannot reconnect) | Working |
| Stale-data and offline indicators | Working |
| Docker image / compose file | Written, **not yet built or tested** |

Linux is the tested client platform. Windows cross-compiles and passes `go vet`, but the Windows metrics code has not been run on a Windows machine.

## Quick start (Linux, from source)

Requires Go 1.24+.

```bash
make build                                   # builds bin/blade-server and bin/blade-client

# 1. Run the portal. --host must list every name/IP clients and browsers use.
./bin/blade-server serve --data ./data --host portal.example.com --host 192.168.1.10
#    The log prints a one-time SETUP TOKEN. Open https://portal.example.com:8443,
#    enter it, and create the owner account.

# 2. In the portal: Add device -> copy the generated command and run it on the target machine:
./bin/blade-client enroll --portal https://portal.example.com:8443 \
    --token <one-time-token> --fingerprint sha256:...
./bin/blade-client run
```

The device appears in the portal as soon as it connects. Full instructions: [INSTALLATION.md](docs/INSTALLATION.md).

The portal uses its own private CA, so your browser will warn about the certificate on first visit. Compare the fingerprint (`blade-server fingerprint`) with what you expect, or import `data/pki/ca.crt` into your browser/OS trust store.

## Documentation

[ARCHITECTURE](docs/ARCHITECTURE.md) · [PROTOCOL](docs/PROTOCOL.md) · [SECURITY & threat model](SECURITY.md) · [PERMISSIONS](docs/PERMISSIONS.md) · [INTEGRATIONS](docs/INTEGRATIONS.md) · [INSTALLATION](docs/INSTALLATION.md) · [OPERATIONS](docs/OPERATIONS.md) · [DEVELOPMENT](docs/DEVELOPMENT.md) · [ROADMAP](docs/ROADMAP.md) · [CHANGELOG](CHANGELOG.md) · [CONTRIBUTING](CONTRIBUTING.md)

## License and branding

The source is licensed under the **GNU AGPL-3.0** (see [LICENSE](LICENSE)). The AGPL is an OSI-approved open-source license and does not permit extra field-of-use restrictions; if Fading Blade later wants restrictions beyond copyleft, that requires a different license and agreement from contributors. The Fading Blade name and branding are **not** licensed by the AGPL; see [TRADEMARKS.md](TRADEMARKS.md).


---

<div align="center">

**A Fading Blade project**

[GitHub Organization](https://github.com/FadingBlade) · [All repositories](https://github.com/orgs/FadingBlade/repositories)

</div>


---

<div align="center">

**A Fading Blade project**

[GitHub Organization](https://github.com/FadingBlade) · [All repositories](https://github.com/orgs/FadingBlade/repositories)

</div>
