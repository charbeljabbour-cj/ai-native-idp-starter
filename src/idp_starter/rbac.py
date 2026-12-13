"""Role-based access control for Control Plane actions.

Identity is expected to arrive from an SSO gateway (OIDC or SAML) that has already
authenticated the caller and mapped directory groups to platform roles. This module only
decides whether a known principal may perform a given action. It is default-deny: an action
that is not listed, or a role that is not recognised, grants nothing.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

Role = Literal["viewer", "builder", "release-manager", "platform-admin"]
Action = Literal[
    "app.read",
    "manifest.validate",
    "preview.create",
    "preview.teardown",
    "preview.expire",
    "release.deploy",
    "release.promote",
    "release.rollback",
]

KNOWN_ROLES: frozenset[str] = frozenset({"viewer", "builder", "release-manager", "platform-admin"})

ROLE_PERMISSIONS: dict[Role, frozenset[Action]] = {
    "viewer": frozenset({"app.read", "manifest.validate"}),
    "builder": frozenset(
        {
            "app.read",
            "manifest.validate",
            "preview.create",
            "preview.teardown",
            "release.deploy",
        }
    ),
    "release-manager": frozenset(
        {
            "app.read",
            "manifest.validate",
            "preview.teardown",
            "release.deploy",
            "release.promote",
            "release.rollback",
        }
    ),
    "platform-admin": frozenset(
        {
            "app.read",
            "manifest.validate",
            "preview.create",
            "preview.teardown",
            "preview.expire",
            "release.deploy",
            "release.promote",
            "release.rollback",
        }
    ),
}


class Principal(BaseModel):
    """Authenticated caller identity with the platform roles granted by SSO group mapping."""

    subject: str = Field(min_length=1, max_length=128)
    roles: frozenset[Role] = Field(default_factory=frozenset)

    @field_validator("subject")
    @classmethod
    def strip_subject(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Principal subject must not be blank.")
        return stripped

    def permissions(self) -> frozenset[Action]:
        """Return the union of permissions granted by every role."""
        granted: set[Action] = set()
        for role in self.roles:
            granted |= ROLE_PERMISSIONS.get(role, frozenset())
        return frozenset(granted)

    def can(self, action: Action) -> bool:
        """Return True when any of the principal's roles grants the action."""
        return action in self.permissions()


class PermissionDeniedError(Exception):
    """Raised when a principal lacks the role required for a Control Plane action."""

    def __init__(self, principal: Principal, action: Action) -> None:
        self.principal = principal
        self.action = action
        roles = ", ".join(sorted(principal.roles)) or "none"
        super().__init__(
            f"Principal '{principal.subject}' (roles: {roles}) is not allowed to '{action}'."
        )


def parse_roles(raw: str) -> frozenset[Role]:
    """Parse a comma-separated role list, rejecting unknown role names."""
    roles: set[Role] = set()
    for item in raw.split(","):
        name = item.strip()
        if not name:
            continue
        if name == "viewer":
            roles.add("viewer")
        elif name == "builder":
            roles.add("builder")
        elif name == "release-manager":
            roles.add("release-manager")
        elif name == "platform-admin":
            roles.add("platform-admin")
        else:
            raise ValueError(f"Unknown role '{name}'. Known roles: {sorted(KNOWN_ROLES)}.")
    return frozenset(roles)
