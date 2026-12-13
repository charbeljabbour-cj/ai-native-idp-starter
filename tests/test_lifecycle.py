"""Deploy, preview, promote and rollback state machine tests."""

from __future__ import annotations

import sqlite3

import pytest

from idp_starter.rbac import Principal
from idp_starter.service import (
    ControlPlaneService,
    InvalidStateError,
    PolicyRejectedError,
    ResourceNotFoundError,
)
from tests.conftest import FakeClock


def _deploy(service: ControlPlaneService, yaml_text: str, sha: str, who: Principal) -> int:
    return service.deploy(manifest_yaml=yaml_text, git_sha=sha, principal=who).version


def test_deploys_create_monotonic_immutable_versions(
    service: ControlPlaneService, builder: Principal, example_yaml: str
) -> None:
    assert _deploy(service, example_yaml, "aaa1111", builder) == 1
    assert _deploy(service, example_yaml, "bbb2222", builder) == 2
    status = service.get_status("expense-tracker", builder)
    assert status.app.active_release_version == 2
    assert [r.version for r in status.releases] == [2, 1]
    assert status.audit_chain_valid

    conn = sqlite3.connect(service.store.db_path)
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        conn.execute("UPDATE releases SET git_sha = 'evil' WHERE version = 1")
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        conn.execute("DELETE FROM releases")
    conn.close()


def test_policy_rejection_writes_no_release_but_is_audited(
    service: ControlPlaneService, builder: Principal, rejected_yaml: str
) -> None:
    with pytest.raises(PolicyRejectedError) as excinfo:
        service.deploy(manifest_yaml=rejected_yaml, git_sha="ccc3333", principal=builder)
    assert "UNAPPROVED_CONNECTOR" in str(excinfo.value)
    assert service.store.get_app("shadow-report") is None
    actions = [e.action for e in service.store.list_audit_entries("shadow-report")]
    assert actions == ["deploy.rejected"]


def test_rollback_appends_new_release_restoring_previous_snapshot(
    service: ControlPlaneService,
    builder: Principal,
    release_manager: Principal,
    example_yaml: str,
) -> None:
    _deploy(service, example_yaml, "aaa1111", builder)
    changed = example_yaml.replace("backup_retention_days: 30", "backup_retention_days: 60")
    _deploy(service, changed, "bbb2222", builder)

    release = service.rollback(app_name="expense-tracker", principal=release_manager)
    assert release.version == 3
    assert release.rollback_from_version == 1
    assert release.git_sha == "aaa1111"
    v1 = service.store.get_release("expense-tracker", 1)
    assert v1 is not None
    assert release.manifest_sha256 == v1.manifest_sha256

    explicit = service.rollback(app_name="expense-tracker", principal=release_manager, to_version=2)
    assert explicit.version == 4
    assert explicit.git_sha == "bbb2222"


def test_rollback_edge_cases(
    service: ControlPlaneService,
    builder: Principal,
    release_manager: Principal,
    example_yaml: str,
) -> None:
    with pytest.raises(ResourceNotFoundError):
        service.rollback(app_name="expense-tracker", principal=release_manager)
    _deploy(service, example_yaml, "aaa1111", builder)
    with pytest.raises(InvalidStateError, match="at least 2 releases"):
        service.rollback(app_name="expense-tracker", principal=release_manager)
    _deploy(service, example_yaml, "bbb2222", builder)
    with pytest.raises(InvalidStateError, match="already the active release"):
        service.rollback(app_name="expense-tracker", principal=release_manager, to_version=2)
    with pytest.raises(ResourceNotFoundError):
        service.rollback(app_name="expense-tracker", principal=release_manager, to_version=99)


def test_preview_promotion_creates_release_and_locks_preview(
    service: ControlPlaneService,
    builder: Principal,
    release_manager: Principal,
    example_yaml: str,
) -> None:
    preview = service.create_preview(
        manifest_yaml=example_yaml,
        pr_number=42,
        branch="feat/receipts",
        git_sha="ddd4444",
        principal=builder,
    )
    assert preview.url == "https://pr-42.expense-tracker.preview.idp.local"
    outcome = service.promote_preview(preview_id=preview.preview_id, principal=release_manager)
    assert outcome.release.version == 1
    assert outcome.release.source_preview_id == preview.preview_id
    assert outcome.preview.status == "promoted"

    with pytest.raises(InvalidStateError, match="status is 'promoted'"):
        service.promote_preview(preview_id=preview.preview_id, principal=release_manager)
    with pytest.raises(InvalidStateError):
        service.teardown_preview(preview_id=preview.preview_id, principal=builder)


def test_new_preview_for_same_pr_supersedes_old_one(
    service: ControlPlaneService, builder: Principal, example_yaml: str
) -> None:
    first = service.create_preview(
        manifest_yaml=example_yaml, pr_number=5, branch="b", git_sha="eee5555", principal=builder
    )
    second = service.create_preview(
        manifest_yaml=example_yaml, pr_number=5, branch="b", git_sha="fff6666", principal=builder
    )
    active = service.list_previews("expense-tracker", builder, status="active")
    assert [p.preview_id for p in active] == [second.preview_id]
    old = service.store.get_preview(first.preview_id)
    assert old is not None and old.status == "torn_down"


def test_preview_ttl_expiry_blocks_promotion(
    service: ControlPlaneService,
    clock: FakeClock,
    builder: Principal,
    release_manager: Principal,
    admin: Principal,
    example_yaml: str,
) -> None:
    preview = service.create_preview(
        manifest_yaml=example_yaml,
        pr_number=9,
        branch="b",
        git_sha="abc9999",
        principal=builder,
        ttl_hours=2,
    )
    clock.advance(hours=1)
    assert service.expire_previews(principal=admin) == []

    clock.advance(hours=1, seconds=1)
    with pytest.raises(InvalidStateError, match="passed its TTL"):
        service.promote_preview(preview_id=preview.preview_id, principal=release_manager)

    expired = service.expire_previews(principal=admin)
    assert [p.preview_id for p in expired] == [preview.preview_id]
    assert expired[0].status == "expired"
    with pytest.raises(InvalidStateError):
        service.teardown_preview(preview_id=preview.preview_id, principal=builder)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"pr_number": 0}, "positive integer"),
        ({"ttl_hours": 0}, "TTL"),
        ({"ttl_hours": 500}, "TTL"),
        ({"git_sha": "x"}, "git_sha"),
        ({"branch": "  "}, "Branch"),
        ({"expected_app_name": "other-app"}, "does not match route"),
    ],
)
def test_preview_input_validation(
    service: ControlPlaneService,
    builder: Principal,
    example_yaml: str,
    kwargs: dict[str, object],
    message: str,
) -> None:
    params: dict[str, object] = {
        "manifest_yaml": example_yaml,
        "pr_number": 1,
        "branch": "feat/a",
        "git_sha": "abc1234",
        "principal": builder,
    }
    params.update(kwargs)
    with pytest.raises(InvalidStateError, match=message):
        service.create_preview(**params)  # type: ignore[arg-type]


def test_audit_chain_detects_tampering(
    service: ControlPlaneService, builder: Principal, example_yaml: str
) -> None:
    _deploy(service, example_yaml, "aaa1111", builder)
    _deploy(service, example_yaml, "bbb2222", builder)
    assert service.store.verify_audit_chain()

    conn = sqlite3.connect(service.store.db_path)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("UPDATE audit_log SET actor = 'mallory'")
    # An attacker with raw file access can drop the guard, but the hash chain still breaks.
    conn.execute("DROP TRIGGER prevent_audit_update")
    conn.execute("UPDATE audit_log SET actor = 'mallory' WHERE id = 1")
    conn.commit()
    conn.close()
    assert not service.store.verify_audit_chain()
