"""Control Plane domain service coordinating RBAC, policy checks, releases, previews, rollbacks."""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from pydantic import BaseModel

from idp_starter.manifest import AppManifest, EnvironmentName, parse_manifest_yaml
from idp_starter.policy import GovernedConnector, PolicyEngine, PolicyEvaluation
from idp_starter.rbac import Action, PermissionDeniedError, Principal
from idp_starter.store import (
    AppRecord,
    AuditEntry,
    ControlPlaneStore,
    PreviewRecord,
    PreviewStatus,
    ReleaseRecord,
)

GIT_SHA_PATTERN = re.compile(r"^[A-Za-z0-9._-]{4,64}$")
DEFAULT_PREVIEW_TTL_HOURS = 72
MAX_PREVIEW_TTL_HOURS = 168

Clock = Callable[[], datetime]


def _system_clock() -> datetime:
    return datetime.now(UTC)


class ControlPlaneError(Exception):
    """Base error raised by ControlPlaneService."""


class PolicyRejectedError(ControlPlaneError):
    """Raised when a manifest violates one or more blocking policy guardrails."""

    def __init__(self, evaluation: PolicyEvaluation) -> None:
        self.evaluation = evaluation
        codes = ", ".join(v.code for v in evaluation.violations)
        super().__init__(f"Policy guardrails rejected manifest ({codes}).")


class ResourceNotFoundError(ControlPlaneError):
    """Raised when a requested app, preview, or release does not exist."""


class InvalidStateError(ControlPlaneError):
    """Raised when a lifecycle transition is invalid, such as promoting a torn-down preview."""


class ValidationOutcome(BaseModel):
    """Combined parsed manifest summary and policy evaluation."""

    app_name: str
    manifest_sha256: str
    evaluation: PolicyEvaluation


class PromoteOutcome(BaseModel):
    """Result of promoting an ephemeral preview into an immutable production release."""

    preview: PreviewRecord
    release: ReleaseRecord


class AppStatus(BaseModel):
    """Operational snapshot of an application."""

    app: AppRecord
    active_release: ReleaseRecord | None
    releases: list[ReleaseRecord]
    active_previews: list[PreviewRecord]
    recent_audit_events: list[AuditEntry]
    audit_chain_valid: bool


class ControlPlaneService:
    """High-level orchestration layer shared by the FastAPI API and the local CLI.

    Every mutating or reading operation takes a Principal and is checked against RBAC first,
    then against policy guardrails, before any state is written.
    """

    def __init__(
        self,
        store: ControlPlaneStore,
        policy: PolicyEngine | None = None,
        clock: Clock | None = None,
    ) -> None:
        self._store = store
        self._policy = policy or PolicyEngine()
        self._clock = clock or _system_clock

    @property
    def store(self) -> ControlPlaneStore:
        """Expose backing store for inspection."""
        return self._store

    @property
    def policy(self) -> PolicyEngine:
        """Expose active policy engine."""
        return self._policy

    def _now(self) -> datetime:
        return self._clock().astimezone(UTC)

    def _authorize(self, principal: Principal, action: Action, app_name: str = "*") -> None:
        if principal.can(action):
            return
        self._store.record_audit_event(
            action="authz.denied",
            app_name=app_name,
            actor=principal.subject,
            environment="control-plane",
            details={"requested_action": action, "roles": sorted(principal.roles)},
        )
        raise PermissionDeniedError(principal, action)

    @staticmethod
    def _check_git_sha(git_sha: str) -> None:
        if not GIT_SHA_PATTERN.match(git_sha):
            raise InvalidStateError(
                "git_sha must be 4-64 characters of letters, digits, '.', '_' or '-'."
            )

    @staticmethod
    def _check_route(manifest: AppManifest, expected_app_name: str | None) -> None:
        if expected_app_name is not None and manifest.name != expected_app_name:
            raise InvalidStateError(
                f"Manifest app name '{manifest.name}' does not match route '{expected_app_name}'."
            )

    def list_connectors(self) -> list[GovernedConnector]:
        """Return allowlisted governed connectors."""
        return self._policy.list_connectors()

    def validate_manifest(
        self,
        manifest_yaml: str,
        principal: Principal,
        environment: EnvironmentName = "production",
    ) -> ValidationOutcome:
        """Parse and evaluate a raw idp.yaml manifest without changing any state."""
        self._authorize(principal, "manifest.validate")
        manifest = parse_manifest_yaml(manifest_yaml)
        evaluation = self._policy.evaluate(manifest, environment=environment)
        return ValidationOutcome(
            app_name=manifest.name,
            manifest_sha256=manifest.sha256(),
            evaluation=evaluation,
        )

    def deploy(
        self,
        *,
        manifest_yaml: str,
        git_sha: str,
        principal: Principal,
        expected_app_name: str | None = None,
    ) -> ReleaseRecord:
        """Validate a manifest against production guardrails and create an immutable release."""
        manifest = parse_manifest_yaml(manifest_yaml)
        self._authorize(principal, "release.deploy", manifest.name)
        self._check_route(manifest, expected_app_name)
        self._check_git_sha(git_sha)

        evaluation = self._policy.evaluate(manifest, environment="production")
        if not evaluation.allowed:
            self._store.record_audit_event(
                action="deploy.rejected",
                app_name=manifest.name,
                actor=principal.subject,
                environment="production",
                details={
                    "git_sha": git_sha,
                    "violation_codes": [v.code for v in evaluation.violations],
                },
            )
            raise PolicyRejectedError(evaluation)

        return self._store.create_release(
            app_name=manifest.name,
            display_name=manifest.display_name,
            owner=manifest.owner,
            environment="production",
            manifest_json=manifest.canonical_json(),
            manifest_sha256=manifest.sha256(),
            git_sha=git_sha,
            deployed_by=principal.subject,
            audit_action="release.deployed",
        )

    def create_preview(
        self,
        *,
        manifest_yaml: str,
        pr_number: int,
        branch: str,
        git_sha: str,
        principal: Principal,
        ttl_hours: int = DEFAULT_PREVIEW_TTL_HOURS,
        expected_app_name: str | None = None,
    ) -> PreviewRecord:
        """Validate a manifest against preview guardrails and provision a TTL-bound preview."""
        manifest = parse_manifest_yaml(manifest_yaml)
        self._authorize(principal, "preview.create", manifest.name)
        self._check_route(manifest, expected_app_name)
        self._check_git_sha(git_sha)
        if pr_number <= 0:
            raise InvalidStateError("Pull request number must be a positive integer.")
        if not 1 <= ttl_hours <= MAX_PREVIEW_TTL_HOURS:
            raise InvalidStateError(
                f"Preview TTL must be between 1 and {MAX_PREVIEW_TTL_HOURS} hours."
            )
        if not branch.strip():
            raise InvalidStateError("Branch name must not be blank.")

        evaluation = self._policy.evaluate(manifest, environment="preview")
        if not evaluation.allowed:
            self._store.record_audit_event(
                action="preview.rejected",
                app_name=manifest.name,
                actor=principal.subject,
                environment="preview",
                details={
                    "pr_number": pr_number,
                    "branch": branch,
                    "violation_codes": [v.code for v in evaluation.violations],
                },
            )
            raise PolicyRejectedError(evaluation)

        now = self._now()
        return self._store.create_preview(
            app_name=manifest.name,
            display_name=manifest.display_name,
            owner=manifest.owner,
            pr_number=pr_number,
            branch=branch,
            git_sha=git_sha,
            manifest_json=manifest.canonical_json(),
            created_by=principal.subject,
            expires_at=(now + timedelta(hours=ttl_hours)).isoformat(),
            now=now.isoformat(),
        )

    def _require_preview(self, preview_id: str) -> PreviewRecord:
        preview = self._store.get_preview(preview_id)
        if preview is None:
            raise ResourceNotFoundError(f"Preview not found: {preview_id}")
        return preview

    def promote_preview(self, *, preview_id: str, principal: Principal) -> PromoteOutcome:
        """Promote an active, unexpired preview to production after re-running guardrails."""
        preview = self._require_preview(preview_id)
        self._authorize(principal, "release.promote", preview.app_name)
        if preview.status != "active":
            raise InvalidStateError(
                f"Preview '{preview_id}' cannot be promoted because its status is "
                f"'{preview.status}'."
            )
        if datetime.fromisoformat(preview.expires_at) <= self._now():
            raise InvalidStateError(f"Preview '{preview_id}' has passed its TTL; redeploy it.")

        manifest = AppManifest.model_validate_json(preview.manifest_json)
        evaluation = self._policy.evaluate(manifest, environment="production")
        if not evaluation.allowed:
            self._store.record_audit_event(
                action="preview.promote_rejected",
                app_name=manifest.name,
                actor=principal.subject,
                environment="production",
                details={
                    "preview_id": preview_id,
                    "violation_codes": [v.code for v in evaluation.violations],
                },
            )
            raise PolicyRejectedError(evaluation)

        release = self._store.create_release(
            app_name=manifest.name,
            display_name=manifest.display_name,
            owner=manifest.owner,
            environment="production",
            manifest_json=manifest.canonical_json(),
            manifest_sha256=manifest.sha256(),
            git_sha=preview.git_sha,
            deployed_by=principal.subject,
            source_preview_id=preview_id,
            audit_action="release.promoted_from_preview",
        )
        updated_preview = self._store.mark_preview_promoted(
            preview_id=preview_id,
            release_version=release.version,
            actor=principal.subject,
        )
        return PromoteOutcome(preview=updated_preview, release=release)

    def teardown_preview(self, *, preview_id: str, principal: Principal) -> PreviewRecord:
        """Tear down an active preview environment."""
        preview = self._require_preview(preview_id)
        self._authorize(principal, "preview.teardown", preview.app_name)
        if preview.status != "active":
            raise InvalidStateError(
                f"Preview '{preview_id}' cannot be torn down because its status is "
                f"'{preview.status}'."
            )
        return self._store.teardown_preview(preview_id=preview_id, actor=principal.subject)

    def expire_previews(self, *, principal: Principal) -> list[PreviewRecord]:
        """Expire every active preview whose TTL has elapsed (run by a platform sweeper)."""
        self._authorize(principal, "preview.expire")
        return self._store.expire_previews(now=self._now().isoformat(), actor=principal.subject)

    def rollback(
        self,
        *,
        app_name: str,
        principal: Principal,
        to_version: int | None = None,
    ) -> ReleaseRecord:
        """Create a new immutable production release restoring a prior release snapshot."""
        self._authorize(principal, "release.rollback", app_name)
        app = self._store.get_app(app_name)
        if app is None:
            raise ResourceNotFoundError(f"Application not found: {app_name}")

        releases = self._store.list_releases(app_name, environment="production")
        if not releases:
            raise InvalidStateError(f"Application '{app_name}' has no production releases.")

        active_version = app.active_release_version or releases[0].version
        if to_version is None:
            if len(releases) < 2:
                raise InvalidStateError(
                    f"Application '{app_name}' needs at least 2 releases to roll back."
                )
            target_version = releases[1].version
        else:
            if to_version == active_version:
                raise InvalidStateError(
                    f"Version {to_version} is already the active release for '{app_name}'."
                )
            target_version = to_version

        target = self._store.get_release(app_name, target_version, environment="production")
        if target is None:
            raise ResourceNotFoundError(
                f"Release version {target_version} not found for application '{app_name}'."
            )

        manifest = AppManifest.model_validate_json(target.manifest_json)
        return self._store.create_release(
            app_name=manifest.name,
            display_name=manifest.display_name,
            owner=manifest.owner,
            environment="production",
            manifest_json=target.manifest_json,
            manifest_sha256=target.manifest_sha256,
            git_sha=target.git_sha,
            deployed_by=principal.subject,
            rollback_from_version=target.version,
            audit_action="release.rolled_back",
        )

    def get_status(self, app_name: str, principal: Principal) -> AppStatus:
        """Return operational status, release history, previews, and audit chain integrity."""
        self._authorize(principal, "app.read", app_name)
        app = self._store.get_app(app_name)
        if app is None:
            raise ResourceNotFoundError(f"Application not found: {app_name}")

        releases = self._store.list_releases(app_name, environment="production")
        active_release: ReleaseRecord | None = None
        if app.active_release_version is not None:
            active_release = self._store.get_release(
                app_name, app.active_release_version, environment="production"
            )
        active_previews = self._store.list_previews(app_name, status="active")
        audit_events = self._store.list_audit_entries(app_name)
        return AppStatus(
            app=app,
            active_release=active_release,
            releases=releases,
            active_previews=active_previews,
            recent_audit_events=audit_events[-20:],
            audit_chain_valid=self._store.verify_audit_chain(),
        )

    def list_apps(self, principal: Principal) -> list[AppRecord]:
        """List all registered applications."""
        self._authorize(principal, "app.read")
        return self._store.list_apps()

    def list_previews(
        self,
        app_name: str,
        principal: Principal,
        status: PreviewStatus | None = None,
    ) -> list[PreviewRecord]:
        """Return preview environments for an application."""
        self._authorize(principal, "app.read", app_name)
        if self._store.get_app(app_name) is None:
            raise ResourceNotFoundError(f"Application not found: {app_name}")
        return self._store.list_previews(app_name, status=status)

    def list_audit_events(
        self, app_name: str, principal: Principal
    ) -> tuple[list[AuditEntry], bool]:
        """Return append-only audit log entries for an app plus chain verification status."""
        self._authorize(principal, "app.read", app_name)
        if self._store.get_app(app_name) is None:
            raise ResourceNotFoundError(f"Application not found: {app_name}")
        return self._store.list_audit_entries(app_name), self._store.verify_audit_chain()
