"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PlatformSettings:
    """Configuration values for the Control Plane API and CLI."""

    db_path: Path = Path(".idp/control-plane.db")
    max_monthly_budget_usd: float = 1000.0
    host: str = "127.0.0.1"
    port: int = 8000
    default_actor: str = "local-builder"
    default_roles: str = "builder,release-manager"

    @classmethod
    def from_env(cls) -> PlatformSettings:
        """Build settings from environment variables with safe defaults."""
        db_raw = os.getenv("IDP_DB_PATH", ".idp/control-plane.db").strip()
        budget_raw = os.getenv("IDP_MAX_MONTHLY_BUDGET_USD", "1000").strip()
        host_raw = os.getenv("IDP_HOST", "127.0.0.1").strip()
        port_raw = os.getenv("IDP_PORT", "8000").strip()
        actor_raw = os.getenv("IDP_DEFAULT_ACTOR", "local-builder").strip()
        roles_raw = os.getenv("IDP_DEFAULT_ROLES", "builder,release-manager").strip()

        return cls(
            db_path=Path(db_raw or ".idp/control-plane.db"),
            max_monthly_budget_usd=float(budget_raw),
            host=host_raw or "127.0.0.1",
            port=int(port_raw),
            default_actor=actor_raw or "local-builder",
            default_roles=roles_raw,
        )
