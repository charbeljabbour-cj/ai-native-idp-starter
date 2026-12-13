from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from idp_starter.cli import EXIT_DENIED, EXIT_OK, EXIT_POLICY, EXIT_USAGE, main
from tests.conftest import EXAMPLE_MANIFEST, REJECTED_MANIFEST


def run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    code = main(list(argv), out=out)
    return code, out.getvalue()


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("IDP_DB_PATH", str(tmp_path / "cli.db"))
    monkeypatch.setenv("IDP_DEFAULT_ROLES", "builder,release-manager")


def test_init_scaffolds_valid_manifest_and_agents_md(tmp_path: Path) -> None:
    target = tmp_path / "leave-planner"
    code, output = run("init", "leave-planner", "--owner", "people-ops", "--dir", str(target))
    assert code == EXIT_OK, output
    agents = (target / "AGENTS.md").read_text(encoding="utf-8")
    assert "`docs-search`" in agents and "idp validate idp.yaml" in agents

    code, output = run("validate", str(target / "idp.yaml"))
    assert code == EXIT_OK, output
    assert "allowed: true" in output

    code, output = run("init", "leave-planner", "--owner", "people-ops", "--dir", str(target))
    assert code == EXIT_USAGE
    assert "Refusing to overwrite" in output


def test_validate_reports_policy_errors_with_exit_code() -> None:
    code, output = run("validate", str(REJECTED_MANIFEST))
    assert code == EXIT_POLICY
    assert "UNAPPROVED_CONNECTOR" in output


def test_deploy_status_and_rollback_flow() -> None:
    assert run("deploy", str(EXAMPLE_MANIFEST), "--git-sha", "ci0001")[0] == EXIT_OK
    assert run("deploy", str(EXAMPLE_MANIFEST), "--git-sha", "ci0002")[0] == EXIT_OK
    code, output = run("rollback", "expense-tracker")
    assert code == EXIT_OK
    assert "v3 restores v1" in output

    code, output = run("status", "expense-tracker", "--json")
    assert code == EXIT_OK
    status = json.loads(output)
    assert status["app"]["active_release_version"] == 3
    assert status["audit_chain_valid"] is True


def test_preview_and_promote_via_cli() -> None:
    code, output = run(
        "preview",
        str(EXAMPLE_MANIFEST),
        "--pr",
        "3",
        "--branch",
        "feat/x",
        "--git-sha",
        "abc1234",
        "--json",
    )
    assert code == EXIT_OK
    preview_id = json.loads(output)["preview_id"]
    code, output = run("promote", preview_id)
    assert code == EXIT_OK
    assert "expense-tracker v1" in output


def test_viewer_role_is_denied_with_dedicated_exit_code() -> None:
    code, output = run("deploy", str(EXAMPLE_MANIFEST), "--git-sha", "ci0001", "--roles", "viewer")
    assert code == EXIT_DENIED
    assert "permission denied" in output


def test_missing_manifest_and_unknown_app_are_usage_errors() -> None:
    assert run("validate", "does/not/exist.yaml")[0] == EXIT_USAGE
    assert run("status", "ghost-app")[0] == EXIT_USAGE
