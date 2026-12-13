from __future__ import annotations

from collections.abc import Callable

from idp_starter.manifest import parse_manifest_yaml
from idp_starter.policy import GovernedConnector, PolicyConfig, PolicyEngine


def _codes(engine: PolicyEngine, yaml_text: str, env: str = "production") -> set[str]:
    manifest = parse_manifest_yaml(yaml_text)
    result = engine.evaluate(manifest, environment="preview" if env == "preview" else "production")
    return {v.code for v in result.violations}


def test_example_manifest_is_allowed(example_yaml: str) -> None:
    result = PolicyEngine().evaluate(parse_manifest_yaml(example_yaml))
    assert result.allowed
    assert result.violations == []
    assert result.warnings == []


def test_counter_example_hits_every_expected_guardrail(rejected_yaml: str) -> None:
    assert _codes(PolicyEngine(), rejected_yaml) == {
        "PUBLIC_WITHOUT_SSO",
        "UNAPPROVED_CONNECTOR",
        "CONNECTOR_SCOPE_DENIED",
        "INLINE_SECRET_FORBIDDEN",
    }


def test_connector_registry_is_default_deny(example_yaml: str) -> None:
    empty_catalog = PolicyEngine(PolicyConfig(connectors={}))
    codes = _codes(empty_catalog, example_yaml)
    assert codes == {"UNAPPROVED_CONNECTOR"}


def test_custom_catalog_entry_enables_connector(example_yaml: str) -> None:
    catalog = {
        name: GovernedConnector(
            name=name, protocol="rest", allowed_scopes=["read", "write"], description="test"
        )
        for name in ("erp-ledger", "chat-notify", "hr-directory")
    }
    assert _codes(PolicyEngine(PolicyConfig(connectors=catalog)), example_yaml) == set()


def test_protocol_mismatch_and_duplicate_connector_are_blocked() -> None:
    yaml_text = (
        "name: good-app\ndisplay_name: Good\nowner: team-a\n"
        "connectors:\n"
        "  - name: erp-ledger\n    protocol: mcp\n"
        "  - name: erp-ledger\n    protocol: rest\n"
    )
    assert _codes(PolicyEngine(), yaml_text) == {
        "CONNECTOR_PROTOCOL_MISMATCH",
        "DUPLICATE_CONNECTOR",
    }


def test_shared_database_is_allowed_in_preview_but_not_production(example_yaml: str) -> None:
    shared = example_yaml.replace("isolated: true", "isolated: false")
    assert _codes(PolicyEngine(), shared, env="preview") == set()
    assert _codes(PolicyEngine(), shared) == {"SHARED_DATABASE_IN_PROD"}


def test_budget_cap_bounds(example_yaml: str, with_budget: Callable[[str, float], str]) -> None:
    engine = PolicyEngine(PolicyConfig(max_monthly_budget_usd=100))
    assert _codes(engine, example_yaml) == {"EXCESSIVE_BUDGET_CAP"}
    assert _codes(engine, with_budget(example_yaml, 0)) == {"INVALID_BUDGET_CAP"}
    assert _codes(engine, with_budget(example_yaml, 100)) == set()


def test_missing_owner_bad_cron_and_env_names_are_blocked() -> None:
    yaml_text = (
        "name: good-app\ndisplay_name: Good\n"
        "schedules:\n"
        "  - name: nightly\n    cron: '0 2 * *'\n    handler: jobs.run\n"
        "  - name: nightly\n    cron: '0 2 * * *'\n    handler: jobs.run\n"
        "env_vars: [lowercase_name]\n"
    )
    assert _codes(PolicyEngine(), yaml_text) == {
        "MISSING_OWNER",
        "INVALID_SCHEDULE_CRON",
        "DUPLICATE_SCHEDULE_NAME",
        "INVALID_ENV_VAR_NAME",
    }


def test_open_sso_groups_is_only_a_warning() -> None:
    result = PolicyEngine().evaluate(
        parse_manifest_yaml("name: good-app\ndisplay_name: Good\nowner: team-a\n")
    )
    assert result.allowed
    assert [w.code for w in result.warnings] == ["OPEN_SSO_GROUPS"]
