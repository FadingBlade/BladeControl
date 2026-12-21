# Integrations

Support matrix for the current version:

| Integration | Status |
|---|---|
| Native Blade agent (Linux) | **Implemented, tested**: enrollment, inventory, metrics, revocation |
| Native Blade agent (Windows) | **Implemented, cross-compiled and vetted, not yet run on Windows** |
| macOS / other platforms | Builds with basic inventory only; no metrics; unsupported |
| Docker Engine API | Planned (milestone 5) |
| SSH | Planned (milestone 6) |
| SNMP (v3 preferred) | Planned (milestone 6) |
| Gateway framework | Planned (milestone 6) |
| HTTP/HTTPS checks, Proxmox, custom extensions | Planned |

## Device model (schema v1)

`store.Device` is the universal record every integration maps onto: stable ID, display name, `integration` type, enrollment state, certificate serial/fingerprint (never key material), client version, inventory, advertised capabilities, last seen, latest metrics. Fields for groups, permissions scope and credential references are reserved for later milestones.

## Capabilities

An integration reports capability identifiers; the UI lists only reported capabilities and shows controls only for operations that exist. Defined today (all read-only data): `inventory.basic`, `metrics.cpu`, `metrics.memory`, `metrics.disk`, `metrics.uptime`, `metrics.load`, `metrics.network`. A capability is advertised only if the platform really produces that data. There are no action capabilities yet.

## Writing an integration

The adapter interface is not yet stable and is deliberately not documented as a public API. It will be defined together with the task engine (milestone 4) so that integrations are designed against real task and permission semantics.
