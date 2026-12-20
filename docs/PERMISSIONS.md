# Permissions

## Current implementation

Exactly one role exists: **owner**. The first account created during setup is the owner and has full access to everything the portal currently offers (view devices, create/revoke enrollment tokens, revoke devices, read the audit log). There is no way to create additional users yet, so no scoped or read-only access exists.

All API routes except `GET /healthz`, `GET /api/v1/status`, `POST /api/v1/setup` and `POST /api/v1/login` require an authenticated session (deny by default: routes are registered through a wrapper that enforces login, CSRF and Origin checks). State-changing routes additionally require the CSRF token.

## Planned model (not implemented)

From the product specification, for milestone 7:

* Organizations → teams → infrastructure groups → devices, with memberships.
* Roles (owner, administrator, operator, read-only, custom) made of granular permissions, assignable at organization, team, group or device scope; a user may be administrator of one group and read-only on another.
* Deny by default; seeing a device never implies permission to act on it.
* Terminal, file, process, service, container, and system-power operations are separate, explicitly granted permissions; terminals are never available to read-only roles.
* The client/gateway enforces a local capability allow-list as a second boundary.
* Permission changes are audited and take effect on the next request.
