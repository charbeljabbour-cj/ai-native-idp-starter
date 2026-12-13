from __future__ import annotations

import pytest

from idp_starter.rbac import PermissionDeniedError, Principal, parse_roles
from idp_starter.service import ControlPlaneService


def test_parse_roles_rejects_unknown_role() -> None:
    assert parse_roles("builder, viewer,") == frozenset({"builder", "viewer"})
    with pytest.raises(ValueError, match="Unknown role 'superuser'"):
        parse_roles("builder,superuser")


def test_principal_without_roles_can_do_nothing() -> None:
    nobody = Principal(subject="guest")
    assert nobody.permissions() == frozenset()
    assert not nobody.can("app.read")


def test_viewer_cannot_deploy_and_denial_is_audited(
    service: ControlPlaneService, viewer: Principal, example_yaml: str
) -> None:
    with pytest.raises(PermissionDeniedError):
        service.deploy(manifest_yaml=example_yaml, git_sha="abc1234", principal=viewer)

    entries = service.store.list_audit_entries("expense-tracker")
    assert [e.action for e in entries] == ["authz.denied"]
    assert entries[0].details["requested_action"] == "release.deploy"
    assert service.store.get_app("expense-tracker") is None


def test_builder_cannot_roll_back_or_promote(
    service: ControlPlaneService, builder: Principal, example_yaml: str
) -> None:
    service.deploy(manifest_yaml=example_yaml, git_sha="abc1234", principal=builder)
    service.deploy(manifest_yaml=example_yaml, git_sha="def5678", principal=builder)
    with pytest.raises(PermissionDeniedError):
        service.rollback(app_name="expense-tracker", principal=builder)
    preview = service.create_preview(
        manifest_yaml=example_yaml,
        pr_number=7,
        branch="feat/x",
        git_sha="aaa1111",
        principal=builder,
    )
    with pytest.raises(PermissionDeniedError):
        service.promote_preview(preview_id=preview.preview_id, principal=builder)


def test_only_platform_admin_can_run_preview_sweeper(
    service: ControlPlaneService, release_manager: Principal, admin: Principal
) -> None:
    with pytest.raises(PermissionDeniedError):
        service.expire_previews(principal=release_manager)
    assert service.expire_previews(principal=admin) == []
