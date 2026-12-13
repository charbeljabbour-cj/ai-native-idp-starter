"""Shared synthetic fixtures. No network, no secrets, no real organisations."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from idp_starter.rbac import Principal
from idp_starter.service import ControlPlaneService
from idp_starter.store import ControlPlaneStore

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_MANIFEST = REPO_ROOT / "examples" / "expense-tracker" / "idp.yaml"
REJECTED_MANIFEST = REPO_ROOT / "examples" / "rejected-shadow-connector" / "idp.yaml"


class FakeClock:
    """Deterministic, manually advanced clock for TTL tests."""

    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, **kwargs: float) -> None:
        self.current = self.current + timedelta(**kwargs)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock(datetime(2030, 1, 15, 9, 0, tzinfo=UTC))


@pytest.fixture
def store(tmp_path: Path) -> ControlPlaneStore:
    return ControlPlaneStore(tmp_path / "control-plane.db")


@pytest.fixture
def service(store: ControlPlaneStore, clock: FakeClock) -> ControlPlaneService:
    return ControlPlaneService(store, clock=clock)


@pytest.fixture
def example_yaml() -> str:
    return EXAMPLE_MANIFEST.read_text(encoding="utf-8")


@pytest.fixture
def rejected_yaml() -> str:
    return REJECTED_MANIFEST.read_text(encoding="utf-8")


@pytest.fixture
def builder() -> Principal:
    return Principal(subject="avery.builder", roles=frozenset({"builder"}))


@pytest.fixture
def release_manager() -> Principal:
    return Principal(subject="rowan.releases", roles=frozenset({"release-manager"}))


@pytest.fixture
def viewer() -> Principal:
    return Principal(subject="sam.viewer", roles=frozenset({"viewer"}))


@pytest.fixture
def admin() -> Principal:
    return Principal(subject="platform-sweeper", roles=frozenset({"platform-admin"}))


@pytest.fixture
def with_budget() -> Callable[[str, float], str]:
    def _replace(yaml_text: str, cap: float) -> str:
        return yaml_text.replace("monthly_cap_usd: 120", f"monthly_cap_usd: {cap}")

    return _replace
