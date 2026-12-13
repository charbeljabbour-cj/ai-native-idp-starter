"""`idp` command-line interface operating on a local SQLite control plane."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from pydantic import BaseModel

from idp_starter import __version__
from idp_starter.config import PlatformSettings
from idp_starter.manifest import ManifestParseError, load_manifest_file
from idp_starter.policy import PolicyConfig, PolicyEngine, PolicyEvaluation
from idp_starter.rbac import PermissionDeniedError, Principal, parse_roles
from idp_starter.scaffold import ScaffoldError, init_project
from idp_starter.service import (
    DEFAULT_PREVIEW_TTL_HOURS,
    ControlPlaneService,
    InvalidStateError,
    PolicyRejectedError,
    ResourceNotFoundError,
)
from idp_starter.store import ControlPlaneStore

EXIT_OK = 0
EXIT_POLICY = 1
EXIT_USAGE = 2
EXIT_DENIED = 3


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="idp",
        description="AI-native Internal Developer Platform starter CLI.",
    )
    parser.add_argument("--version", action="version", version=f"idp {__version__}")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", type=Path, default=None, help="SQLite control plane path.")
    common.add_argument("--actor", default=None, help="Principal subject for audit events.")
    common.add_argument("--roles", default=None, help="Comma-separated platform roles.")
    common.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser(
        "init", parents=[common], help="Scaffold idp.yaml and AGENTS.md for a new app."
    )
    p_init.add_argument("name", help="Kebab-case app name.")
    p_init.add_argument("--owner", required=True, help="Accountable owner team or group.")
    p_init.add_argument("--dir", type=Path, default=None, help="Target directory.")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files.")

    p_val = sub.add_parser(
        "validate", parents=[common], help="Validate a manifest against schema and policy."
    )
    p_val.add_argument("manifest", type=Path)
    p_val.add_argument("--env", choices=["preview", "production"], default="production")

    p_dep = sub.add_parser(
        "deploy", parents=[common], help="Deploy a manifest as a new immutable release."
    )
    p_dep.add_argument("manifest", type=Path)
    p_dep.add_argument("--git-sha", required=True)

    p_prev = sub.add_parser(
        "preview", parents=[common], help="Create an ephemeral pull request preview."
    )
    p_prev.add_argument("manifest", type=Path)
    p_prev.add_argument("--pr", type=int, required=True, dest="pr_number")
    p_prev.add_argument("--branch", required=True)
    p_prev.add_argument("--git-sha", required=True)
    p_prev.add_argument("--ttl-hours", type=int, default=DEFAULT_PREVIEW_TTL_HOURS)

    p_prom = sub.add_parser(
        "promote", parents=[common], help="Promote an active preview to production."
    )
    p_prom.add_argument("preview_id")

    p_tear = sub.add_parser("teardown", parents=[common], help="Tear down an active preview.")
    p_tear.add_argument("preview_id")

    sub.add_parser(
        "expire-previews", parents=[common], help="Expire previews whose TTL has elapsed."
    )

    p_rb = sub.add_parser("rollback", parents=[common], help="Roll back to a previous release.")
    p_rb.add_argument("app")
    p_rb.add_argument("--to-version", type=int, default=None)

    p_stat = sub.add_parser(
        "status", parents=[common], help="Show releases, previews and audit integrity."
    )
    p_stat.add_argument("app")

    p_aud = sub.add_parser(
        "audit", parents=[common], help="Print the append-only audit log for an app."
    )
    p_aud.add_argument("app")

    sub.add_parser("connectors", parents=[common], help="List the governed connector catalog.")
    return parser


def _emit(out: TextIO, as_json: bool, payload: BaseModel | list[BaseModel], text: str) -> None:
    if as_json:
        if isinstance(payload, list):
            data = [item.model_dump(mode="json") for item in payload]
            out.write(json.dumps(data, indent=2) + "\n")
        else:
            out.write(payload.model_dump_json(indent=2) + "\n")
    else:
        out.write(text + "\n")


def _format_evaluation(evaluation: PolicyEvaluation) -> str:
    lines = [
        f"environment: {evaluation.environment}",
        f"allowed: {str(evaluation.allowed).lower()}",
    ]
    for v in evaluation.violations:
        lines.append(f"  ERROR   {v.code:<28} {v.field}: {v.message}")
    for w in evaluation.warnings:
        lines.append(f"  WARNING {w.code:<28} {w.field}: {w.message}")
    return "\n".join(lines)


def _run(args: argparse.Namespace, out: TextIO) -> int:
    settings = PlatformSettings.from_env()

    if args.command == "init":
        target = args.dir if args.dir is not None else Path(args.name)
        written = init_project(target, args.name, args.owner, force=args.force)
        out.write("\n".join(f"created {p.as_posix()}" for p in written) + "\n")
        return EXIT_OK

    policy = PolicyEngine(PolicyConfig(max_monthly_budget_usd=settings.max_monthly_budget_usd))
    principal = Principal(
        subject=args.actor or settings.default_actor,
        roles=parse_roles(args.roles if args.roles is not None else settings.default_roles),
    )

    if args.command == "connectors":
        connectors = policy.list_connectors()
        text = "\n".join(
            f"{c.name:<22} {c.protocol:<5} {','.join(c.allowed_scopes):<11} {c.description}"
            for c in connectors
        )
        _emit(out, args.json, list(connectors), text)
        return EXIT_OK

    store = ControlPlaneStore(args.db if args.db is not None else settings.db_path)
    service = ControlPlaneService(store, policy)

    if args.command == "validate":
        _, raw = load_manifest_file(args.manifest)
        outcome = service.validate_manifest(raw, principal, environment=args.env)
        text = f"app: {outcome.app_name}\n" + _format_evaluation(outcome.evaluation)
        _emit(out, args.json, outcome, text)
        return EXIT_OK if outcome.evaluation.allowed else EXIT_POLICY

    if args.command == "deploy":
        _, raw = load_manifest_file(args.manifest)
        release = service.deploy(manifest_yaml=raw, git_sha=args.git_sha, principal=principal)
        text = f"deployed {release.app_name} v{release.version} (git {release.git_sha})"
        _emit(out, args.json, release, text)
        return EXIT_OK

    if args.command == "preview":
        _, raw = load_manifest_file(args.manifest)
        preview = service.create_preview(
            manifest_yaml=raw,
            pr_number=args.pr_number,
            branch=args.branch,
            git_sha=args.git_sha,
            principal=principal,
            ttl_hours=args.ttl_hours,
        )
        text = f"preview {preview.preview_id} at {preview.url} (expires {preview.expires_at})"
        _emit(out, args.json, preview, text)
        return EXIT_OK

    if args.command == "promote":
        promoted = service.promote_preview(preview_id=args.preview_id, principal=principal)
        text = (
            f"promoted {args.preview_id} to {promoted.release.app_name} v{promoted.release.version}"
        )
        _emit(out, args.json, promoted, text)
        return EXIT_OK

    if args.command == "teardown":
        preview = service.teardown_preview(preview_id=args.preview_id, principal=principal)
        _emit(out, args.json, preview, f"torn down {preview.preview_id}")
        return EXIT_OK

    if args.command == "expire-previews":
        expired = service.expire_previews(principal=principal)
        text = f"expired {len(expired)} preview(s)"
        _emit(out, args.json, list(expired), text)
        return EXIT_OK

    if args.command == "rollback":
        release = service.rollback(
            app_name=args.app, principal=principal, to_version=args.to_version
        )
        text = (
            f"rolled back {release.app_name}: v{release.version} restores "
            f"v{release.rollback_from_version}"
        )
        _emit(out, args.json, release, text)
        return EXIT_OK

    if args.command == "status":
        status = service.get_status(args.app, principal)
        active = status.active_release
        lines = [
            f"app: {status.app.name} ({status.app.display_name}), owner: {status.app.owner}",
            f"active release: v{active.version} (git {active.git_sha})" if active else "none",
            f"releases: {len(status.releases)}",
            f"active previews: {len(status.active_previews)}",
            f"audit chain valid: {str(status.audit_chain_valid).lower()}",
        ]
        _emit(out, args.json, status, "\n".join(lines))
        return EXIT_OK

    if args.command == "audit":
        entries, valid = service.list_audit_events(args.app, principal)
        lines = [f"{e.timestamp} {e.actor:<16} {e.action:<30} {e.details}" for e in entries]
        lines.append(f"chain valid: {str(valid).lower()}")
        _emit(out, args.json, list(entries), "\n".join(lines))
        return EXIT_OK

    raise InvalidStateError(f"Unknown command: {args.command}")  # pragma: no cover


def main(argv: Sequence[str] | None = None, out: TextIO | None = None) -> int:
    """Entry point for the `idp` console script."""
    stream = out or sys.stdout
    args = _build_parser().parse_args(argv)
    try:
        return _run(args, stream)
    except PolicyRejectedError as exc:
        stream.write(f"policy rejected:\n{_format_evaluation(exc.evaluation)}\n")
        return EXIT_POLICY
    except PermissionDeniedError as exc:
        stream.write(f"permission denied: {exc}\n")
        return EXIT_DENIED
    except (
        ManifestParseError,
        ScaffoldError,
        InvalidStateError,
        ResourceNotFoundError,
        ValueError,
    ) as exc:
        stream.write(f"error: {exc}\n")
        return EXIT_USAGE


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
