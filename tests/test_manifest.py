from __future__ import annotations

import pytest

from idp_starter.manifest import ManifestParseError, dump_manifest_yaml, parse_manifest_yaml


def test_example_manifest_parses_with_defaults(example_yaml: str) -> None:
    manifest = parse_manifest_yaml(example_yaml)
    assert manifest.name == "expense-tracker"
    assert [c.name for c in manifest.connectors] == ["erp-ledger", "chat-notify", "hr-directory"]
    assert manifest.database.isolated is True


def test_manifest_hash_is_stable_across_yaml_round_trip(example_yaml: str) -> None:
    original = parse_manifest_yaml(example_yaml)
    round_tripped = parse_manifest_yaml(dump_manifest_yaml(original))
    assert original.sha256() == round_tripped.sha256()


@pytest.mark.parametrize(
    ("snippet", "expected"),
    [
        ("name: Bad_Name\ndisplay_name: Bad\n", "kebab-case"),
        ("name: good-app\ndisplay_name: Good\nunknown_field: 1\n", "Extra inputs"),
        ("- just\n- a list\n", "YAML mapping"),
        ("name: [unclosed\n", "Invalid YAML"),
        (
            "name: good-app\ndisplay_name: Good\nconnectors:\n  - name: docs-search\n"
            "    scopes: []\n",
            "At least one connector scope",
        ),
    ],
)
def test_invalid_manifests_are_rejected(snippet: str, expected: str) -> None:
    with pytest.raises(ManifestParseError, match=expected):
        parse_manifest_yaml(snippet)


def test_duplicate_scopes_are_collapsed() -> None:
    manifest = parse_manifest_yaml(
        "name: good-app\ndisplay_name: Good\nconnectors:\n"
        "  - name: docs-search\n    scopes: [read, read]\n"
    )
    assert manifest.connectors[0].scopes == ["read"]
