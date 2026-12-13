# ADR 0003: Identity from the SSO gateway, RBAC checked before policy

- Status: Accepted
- Date: 2026-12-13

## Context

The control plane changes production systems, so every action needs an accountable identity
and a permission check. Building a login flow into the control plane would duplicate the
organisation's identity provider and widen the attack surface.

## Decision

- Authentication is delegated to an SSO gateway (OIDC or SAML proxy) in front of the API. The
  gateway maps directory groups to platform roles and injects `X-IDP-Subject` and
  `X-IDP-Roles`, stripping any client-supplied copies.
- The control plane only authorises. Four roles (`viewer`, `builder`, `release-manager`,
  `platform-admin`) map to explicit actions; unknown roles are rejected and unlisted actions are
  denied.
- `ControlPlaneService` checks RBAC first on every operation, before trusting the manifest or
  touching state. Denials are written to the audit log as `authz.denied`.
- The local CLI builds a principal from `--actor/--roles` or `IDP_DEFAULT_ACTOR/ROLES`; it is a
  single-user developer tool and does not claim to be a security boundary.

## Consequences

- Role design stays reviewable in one dictionary and is covered by tests.
- The API is only safe behind the gateway. Exposing it directly would let callers spoof headers;
  this is documented in the README and the module docstring.
- Per-app ownership checks (for example, only members of the owner group may deploy) are a
  natural next step and would slot into the same `_authorize` hook.
