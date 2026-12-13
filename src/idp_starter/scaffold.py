"""Project scaffolding for `idp init`: a starter manifest plus an AGENTS.md for coding agents."""

from __future__ import annotations

from pathlib import Path

from idp_starter.manifest import SLUG_PATTERN, AppManifest, dump_manifest_yaml
from idp_starter.policy import GovernedConnector, PolicyEngine

AGENTS_TEMPLATE = """# AGENTS.md for {display_name}

This file onboards AI coding agents working on `{name}`, an internal business app hosted on
the platform. Read it fully before changing code or `idp.yaml`.

## Ground rules

- `idp.yaml` is the contract with the platform. Keep it valid: run `idp validate idp.yaml`
  after every edit and fix every error before proposing a change.
- Never put secret values in `idp.yaml`, source code, or commit messages. Declare variable
  names under `env_vars` (UPPER_SNAKE_CASE) and ask a human to set the values.
- Only bind connectors from the approved catalog below, with the smallest scopes that work.
  Anything else is rejected by policy (default-deny); do not work around it.
- Ship through a preview first: `idp preview idp.yaml --pr <number> --branch <branch>`.
  Production deploys, promotions and rollbacks are human decisions; propose them, do not run
  them on your own.
- Keep the owner (`{owner}`) informed in the pull request description.

## Approved connectors

| Connector | Protocol | Allowed scopes | Purpose |
| --- | --- | --- | --- |
{connector_rows}

## Useful commands

```bash
idp validate idp.yaml                 # schema + policy check, no state change
idp validate idp.yaml --env preview   # check against preview rules
idp preview idp.yaml --pr 12 --branch feature/x --git-sha abc1234
idp status {name}                    # releases, previews and audit integrity
```

## Definition of done

1. `idp validate idp.yaml` reports `allowed: true` with no errors.
2. Tests for the change pass locally.
3. A preview exists for the pull request and its URL is in the description.
"""


class ScaffoldError(ValueError):
    """Raised when `idp init` cannot create a project."""


def _connector_rows(connectors: list[GovernedConnector]) -> str:
    rows = [
        f"| `{c.name}` | {c.protocol} | {', '.join(c.allowed_scopes)} | {c.description} |"
        for c in connectors
    ]
    return "\n".join(rows)


def starter_manifest(name: str, owner: str) -> AppManifest:
    """Return a policy-compliant starter manifest for a new internal app."""
    return AppManifest.model_validate(
        {
            "name": name,
            "display_name": name.replace("-", " ").title(),
            "description": "Internal business app scaffolded by idp init.",
            "owner": owner,
            "runtime": "python-3.12",
            "ingress": {"visibility": "internal"},
            "sso": {"enabled": True, "provider": "oidc", "allowed_groups": [f"{name}-users"]},
            "database": {"isolated": True, "engine": "postgres", "backup_retention_days": 14},
            "connectors": [{"name": "docs-search", "protocol": "mcp", "scopes": ["read"]}],
            "schedules": [],
            "budget": {"monthly_cap_usd": 50.0, "alert_threshold_pct": 80},
            "env_vars": ["APP_LOG_LEVEL"],
        }
    )


def render_agents_md(manifest: AppManifest, policy: PolicyEngine) -> str:
    """Render the AGENTS.md onboarding file for a manifest and the active connector catalog."""
    return AGENTS_TEMPLATE.format(
        display_name=manifest.display_name,
        name=manifest.name,
        owner=manifest.owner,
        connector_rows=_connector_rows(policy.list_connectors()),
    )


def init_project(
    target_dir: Path,
    name: str,
    owner: str,
    policy: PolicyEngine | None = None,
    force: bool = False,
) -> list[Path]:
    """Create idp.yaml and AGENTS.md in target_dir and return the written paths."""
    if not SLUG_PATTERN.match(name):
        raise ScaffoldError(
            f"App name '{name}' must be kebab-case (3-50 chars, lowercase letters, digits, "
            "hyphens)."
        )
    if not owner.strip():
        raise ScaffoldError("An owner team or group is required.")

    engine = policy or PolicyEngine()
    manifest = starter_manifest(name, owner.strip())
    files = {
        target_dir / "idp.yaml": dump_manifest_yaml(manifest),
        target_dir / "AGENTS.md": render_agents_md(manifest, engine),
    }
    existing = [p for p in files if p.exists()]
    if existing and not force:
        joined = ", ".join(str(p) for p in existing)
        raise ScaffoldError(f"Refusing to overwrite existing files: {joined} (use --force).")

    target_dir.mkdir(parents=True, exist_ok=True)
    for path, content in files.items():
        path.write_text(content, encoding="utf-8", newline="\n")
    return list(files)
