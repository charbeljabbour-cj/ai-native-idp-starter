# ai-native-idp-starter

[![CI](https://github.com/charbeljabbour-cj/ai-native-idp-starter/actions/workflows/ci.yml/badge.svg)](https://github.com/charbeljabbour-cj/ai-native-idp-starter/actions/workflows/ci.yml)

A small, working starter for an **AI-native Internal Developer Platform (IDP)**: the control
plane that lets business builders, paired with AI coding agents, ship internal apps without
bypassing security, cost or change-management rules.

The platform's job is to make the safe path the easy path. A builder (or their agent) describes
the app in one declarative `idp.yaml`; the control plane checks who is asking (RBAC), checks what
they are asking for (policy-as-code, default-deny connectors), and only then records an
immutable release with a tamper-evident audit trail.

All data in this repository is synthetic.

## What is included

| Capability | Where |
| --- | --- |
| Declarative app manifest (`idp.yaml`), Pydantic-validated, unknown fields rejected | `src/idp_starter/manifest.py` |
| Governed connector registry with scoped permissions, **default-deny** | `src/idp_starter/policy.py` |
| Guardrails: SSO for public ingress, isolated prod DB, budget caps, cron, no inline secrets | `src/idp_starter/policy.py` |
| SSO-mapped RBAC on every control-plane action, denials audited | `src/idp_starter/rbac.py` |
| Deploy, preview, promote, teardown, TTL expiry, rollback state machine | `src/idp_starter/service.py` |
| Immutable release history and append-only, hash-chained audit log (SQLite triggers) | `src/idp_starter/store.py` |
| `idp init` scaffolding that writes an `AGENTS.md` onboarding file for coding agents | `src/idp_starter/scaffold.py` |
| CLI (`idp ...`) and FastAPI control plane sharing one service layer | `src/idp_starter/cli.py`, `api.py` |
| Synthetic examples, including a manifest that policy must reject | `examples/` |

## Architecture

```mermaid
flowchart LR
    subgraph Builders
        H[Builder]
        A[AI coding agent<br/>reads AGENTS.md]
    end
    H -- idp CLI --> CLI[idp CLI]
    A -- idp CLI --> CLI
    GW[SSO gateway<br/>OIDC / SAML] -- X-IDP-Subject<br/>X-IDP-Roles --> API[FastAPI control plane]
    H -- HTTPS --> GW

    CLI --> SVC
    API --> SVC
    subgraph Control plane
        SVC[ControlPlaneService]
        RBAC[RBAC<br/>role to action]
        POL[Policy engine<br/>default-deny connectors]
        REG[(Connector registry)]
        SVC --> RBAC
        SVC --> POL
        POL --> REG
    end
    SVC --> DB[(SQLite store<br/>apps, immutable releases,<br/>previews with TTL,<br/>hash-chained audit log)]
```

Request flow for every action: **authorise principal, parse manifest, evaluate policy, write
state and audit event in one transaction**. A failure at any step is recorded in the audit log
and nothing else changes.

### Lifecycle

```mermaid
stateDiagram-v2
    [*] --> active: idp preview (TTL 1-168h)
    active --> active: new push to same PR supersedes
    active --> promoted: idp promote (release-manager)
    active --> torn_down: idp teardown
    active --> expired: TTL elapsed + sweeper
    promoted --> [*]
    torn_down --> [*]
    expired --> [*]
```

Production releases are append-only: `v1, v2, ...`. A rollback never rewrites history; it
appends a new release (`v3`) that carries the manifest and git SHA of the target version and
records `rollback_from_version`.

## Quickstart

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --extra dev
uv run idp validate examples/expense-tracker/idp.yaml
uv run idp deploy examples/expense-tracker/idp.yaml --git-sha a1b2c3d
uv run idp status expense-tracker
```

Run the control plane API:

```bash
uv run uvicorn idp_starter.api:create_app --factory --reload
curl -s localhost:8000/v1/connectors
curl -s -X POST localhost:8000/v1/validate \
  -H 'X-IDP-Subject: avery' -H 'X-IDP-Roles: builder' -H 'content-type: application/json' \
  -d "{\"manifest_yaml\": $(python -c 'import json;print(json.dumps(open("examples/expense-tracker/idp.yaml").read()))')}"
```

Or with Docker: `docker build -t idp-starter . && docker run -p 8000:8000 idp-starter`.

Configuration is read from environment variables; see [`.env.example`](.env.example). No API
keys are needed: everything runs offline against a local SQLite file.

## CLI usage

```text
idp init <name> --owner <team> [--dir DIR] [--force]   scaffold idp.yaml + AGENTS.md
idp validate <idp.yaml> [--env preview|production]      schema + policy check, no state change
idp deploy <idp.yaml> --git-sha <sha>                   new immutable production release
idp preview <idp.yaml> --pr N --branch B --git-sha S [--ttl-hours H]
idp promote <preview-id>                                preview -> production release
idp teardown <preview-id>
idp expire-previews                                     TTL sweeper (platform-admin)
idp rollback <app> [--to-version N]
idp status <app>
idp audit <app>
idp connectors                                          governed connector catalog
```

Every subcommand accepts `--db PATH`, `--actor NAME`, `--roles r1,r2` and `--json`.

Exit codes: `0` success, `1` policy rejected, `2` usage or state error, `3` permission denied.
CI pipelines and agents can branch on these without parsing text.

Example of the policy rejecting a manifest:

```text
$ idp validate examples/rejected-shadow-connector/idp.yaml
app: shadow-report
environment: production
allowed: false
  ERROR   PUBLIC_WITHOUT_SSO           sso.enabled: Public ingress requires SSO ...
  ERROR   UNAPPROVED_CONNECTOR         connectors[0].name: Connector 'personal-spreadsheet' ...
  ERROR   CONNECTOR_SCOPE_DENIED       connectors[1].scopes: ... does not permit scopes ['write']
  ERROR   INLINE_SECRET_FORBIDDEN      env_vars[0]: Declare environment variable names only ...
```

## Roles

| Action | viewer | builder | release-manager | platform-admin |
| --- | :-: | :-: | :-: | :-: |
| `app.read`, `manifest.validate` | yes | yes | yes | yes |
| `preview.create` | | yes | | yes |
| `preview.teardown` | | yes | yes | yes |
| `release.deploy` | | yes | yes | yes |
| `release.promote`, `release.rollback` | | | yes | yes |
| `preview.expire` | | | | yes |

Builders can ship to production directly from a passing manifest, but promotion and rollback
(the "change the live system on someone else's behalf" actions) need a release manager. Adjust
`ROLE_PERMISSIONS` to fit your change-management process.

## Design rationale

- **One manifest, one contract.** Agents are good at editing structured files and bad at
  guessing tribal rules. `idp.yaml` is strict (`extra="forbid"`), so a typo fails fast and the
  error tells the agent exactly which field to fix.
- **Policy in code, not in a wiki.** Guardrails are plain Python returning machine-readable
  violation codes, unit-tested like any other logic. See [ADR 0001](docs/adr/0001-default-deny-connector-registry.md).
- **Default-deny integrations.** The fastest way an internal app leaks data is an unreviewed
  connector. Apps may only bind catalog entries, with scopes the catalog allows.
- **Authorisation before evaluation.** RBAC runs before any manifest is trusted, and every
  denial is itself an audit event. See [ADR 0003](docs/adr/0003-sso-gateway-rbac.md).
- **History is append-only.** Releases and audit rows are protected by SQLite triggers, and the
  audit log is SHA-256 hash-chained so tampering with the file is detectable. Rollback is a new
  release. See [ADR 0002](docs/adr/0002-immutable-releases-and-audit-chain.md).
- **Previews are cheap and temporary.** Each PR gets one active preview; new pushes supersede
  it, and a TTL plus a sweeper stops forgotten environments from accruing cost.
- **Agent onboarding is generated, not hand-written.** `idp init` renders `AGENTS.md` from the
  live connector catalog, so the rules an agent reads match the rules the platform enforces.
- **Deterministic and offline.** The service takes an injectable clock; tests never sleep or
  touch the network.

## Scope and non-goals

This is a starter, not a hosted platform. It records intent and state; it does not build
containers, provision cloud resources or run the gateway. Those are the natural extension
points: a deploy worker that reads new releases, and an SSO proxy that injects the identity
headers. The `X-IDP-*` headers must only be trusted behind such a gateway.

## Development

```bash
uv sync --extra dev
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src
uv run pytest -v
```

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs the same checks on Python 3.11
and 3.12, plus CLI smoke tests including a check that the counter-example is rejected.

## License

[MIT](LICENSE)
