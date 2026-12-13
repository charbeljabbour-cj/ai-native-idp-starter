"""Declarative application manifest schema (idp.yaml) and YAML helpers."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

SLUG_PATTERN = re.compile(r"^[a-z][a-z0-9-]{1,48}[a-z0-9]$")
ENV_NAME_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")

ConnectorProtocol = Literal["mcp", "rest"]
ConnectorScope = Literal["read", "write"]
IngressVisibility = Literal["internal", "public"]
SsoProvider = Literal["oidc", "saml"]
DatabaseEngine = Literal["sqlite", "postgres"]
RuntimeName = Literal["python-3.11", "python-3.12", "node-22"]
EnvironmentName = Literal["preview", "production"]


class ManifestParseError(ValueError):
    """Raised when an idp.yaml document cannot be parsed or fails schema validation."""


class IngressPolicy(BaseModel):
    """Network exposure settings for an application."""

    model_config = ConfigDict(extra="forbid")

    visibility: IngressVisibility = "internal"
    custom_domain: str | None = None


class SsoPolicy(BaseModel):
    """Single sign-on settings enforced at the platform gateway."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    provider: SsoProvider = "oidc"
    allowed_groups: list[str] = Field(default_factory=list)


class DatabaseSpec(BaseModel):
    """Per-application database isolation and backup policy."""

    model_config = ConfigDict(extra="forbid")

    isolated: bool = True
    engine: DatabaseEngine = "postgres"
    backup_retention_days: int = Field(default=14, ge=1, le=365)


def _default_scopes() -> list[ConnectorScope]:
    return ["read"]


class ConnectorSpec(BaseModel):
    """Governed connector binding for an MCP or REST service."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=64)
    protocol: ConnectorProtocol = "mcp"
    scopes: list[ConnectorScope] = Field(default_factory=_default_scopes)

    @field_validator("scopes")
    @classmethod
    def deduplicate_scopes(cls, value: list[ConnectorScope]) -> list[ConnectorScope]:
        if not value:
            raise ValueError("At least one connector scope is required.")
        seen: list[ConnectorScope] = []
        for scope in value:
            if scope not in seen:
                seen.append(scope)
        return seen


class ScheduleSpec(BaseModel):
    """Declarative cron job executed by the platform scheduler."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=64)
    cron: str = Field(min_length=5, max_length=64)
    handler: str = Field(min_length=2, max_length=128)
    timeout_seconds: int = Field(default=60, ge=5, le=900)


class BudgetPolicy(BaseModel):
    """Monthly infrastructure spend cap and warning threshold."""

    model_config = ConfigDict(extra="forbid")

    monthly_cap_usd: float = Field(default=200.0)
    alert_threshold_pct: int = Field(default=80, ge=10, le=100)


class AppManifest(BaseModel):
    """Declarative idp.yaml manifest for an AI-native platform application."""

    model_config = ConfigDict(extra="forbid")

    api_version: Literal["idp.dev/v1"] = "idp.dev/v1"
    name: str
    display_name: str = Field(min_length=2, max_length=100)
    description: str = Field(default="", max_length=500)
    owner: str = Field(default="", max_length=100)
    runtime: RuntimeName = "python-3.12"
    ingress: IngressPolicy = Field(default_factory=IngressPolicy)
    sso: SsoPolicy = Field(default_factory=SsoPolicy)
    database: DatabaseSpec = Field(default_factory=DatabaseSpec)
    connectors: list[ConnectorSpec] = Field(default_factory=list)
    schedules: list[ScheduleSpec] = Field(default_factory=list)
    budget: BudgetPolicy = Field(default_factory=BudgetPolicy)
    env_vars: list[str] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def validate_slug(cls, value: str) -> str:
        if not SLUG_PATTERN.match(value):
            raise ValueError(
                "App name must be kebab-case (3-50 chars, lowercase letters, digits, hyphens)."
            )
        return value

    def canonical_json(self) -> str:
        """Return deterministic JSON representation for hashing and immutable storage."""
        return self.model_dump_json()

    def sha256(self) -> str:
        """Return SHA-256 digest of the canonical manifest representation."""
        return hashlib.sha256(self.canonical_json().encode("utf-8")).hexdigest()


def parse_manifest_yaml(raw_yaml: str) -> AppManifest:
    """Parse a YAML string into a validated AppManifest."""
    try:
        loaded: Any = yaml.safe_load(raw_yaml)
    except yaml.YAMLError as exc:
        raise ManifestParseError(f"Invalid YAML syntax: {exc}") from exc

    if not isinstance(loaded, dict):
        raise ManifestParseError("Manifest root must be a YAML mapping.")

    try:
        return AppManifest.model_validate(loaded)
    except Exception as exc:
        raise ManifestParseError(f"Manifest schema validation failed: {exc}") from exc


def load_manifest_file(path: Path) -> tuple[AppManifest, str]:
    """Read an idp.yaml file from disk and return the parsed manifest plus raw YAML."""
    if not path.exists():
        raise ManifestParseError(f"Manifest file not found: {path}")
    raw_yaml = path.read_text(encoding="utf-8")
    return parse_manifest_yaml(raw_yaml), raw_yaml


def dump_manifest_yaml(manifest: AppManifest) -> str:
    """Serialize an AppManifest into readable YAML."""
    data = manifest.model_dump(mode="json", exclude_none=True)
    return str(yaml.safe_dump(data, sort_keys=False))
