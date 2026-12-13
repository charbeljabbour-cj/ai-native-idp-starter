"""Policy-as-code guardrails for validating AppManifest deployments."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, Field

from idp_starter.manifest import (
    ENV_NAME_PATTERN,
    AppManifest,
    ConnectorProtocol,
    ConnectorScope,
    EnvironmentName,
)

Severity = Literal["error", "warning"]

CRON_FIELD_PATTERN = re.compile(r"^[0-9*/,\-]+$")


class GovernedConnector(BaseModel):
    """Catalog entry describing an allowlisted platform connector."""

    name: str
    protocol: ConnectorProtocol
    allowed_scopes: list[ConnectorScope]
    description: str


class PolicyViolation(BaseModel):
    """Single policy finding produced during manifest evaluation."""

    code: str
    severity: Severity
    field: str
    message: str


class PolicyEvaluation(BaseModel):
    """Aggregate result returned by the policy engine."""

    allowed: bool
    environment: EnvironmentName
    violations: list[PolicyViolation] = Field(default_factory=list)
    warnings: list[PolicyViolation] = Field(default_factory=list)


def default_connector_catalog() -> dict[str, GovernedConnector]:
    """Return the built-in allowlist of governed MCP and REST connectors."""
    entries = [
        GovernedConnector(
            name="crm-accounts",
            protocol="mcp",
            allowed_scopes=["read", "write"],
            description="Customer account lookup and note updates over MCP.",
        ),
        GovernedConnector(
            name="ticketing-hub",
            protocol="mcp",
            allowed_scopes=["read", "write"],
            description="IT and operations incident queue over MCP.",
        ),
        GovernedConnector(
            name="docs-search",
            protocol="mcp",
            allowed_scopes=["read"],
            description="Internal knowledge base semantic search over MCP.",
        ),
        GovernedConnector(
            name="analytics-warehouse",
            protocol="mcp",
            allowed_scopes=["read"],
            description="Read-only governed SQL metrics queries over MCP.",
        ),
        GovernedConnector(
            name="erp-ledger",
            protocol="rest",
            allowed_scopes=["read"],
            description="Read-only financial ledger lookup over REST.",
        ),
        GovernedConnector(
            name="hr-directory",
            protocol="rest",
            allowed_scopes=["read"],
            description="Employee and department directory over REST.",
        ),
        GovernedConnector(
            name="chat-notify",
            protocol="rest",
            allowed_scopes=["write"],
            description="Outbound approval and alert messages over REST.",
        ),
    ]
    return {item.name: item for item in entries}


@dataclass(frozen=True)
class PolicyConfig:
    """Configurable thresholds enforced by PolicyEngine."""

    max_monthly_budget_usd: float = 1000.0
    require_isolated_database_in_prod: bool = True
    require_sso_for_public_ingress: bool = True
    max_schedules_per_app: int = 10
    connectors: dict[str, GovernedConnector] = field(default_factory=default_connector_catalog)


class PolicyEngine:
    """Evaluates an AppManifest against platform security and FinOps guardrails."""

    def __init__(self, config: PolicyConfig | None = None) -> None:
        self._config = config or PolicyConfig()

    @property
    def config(self) -> PolicyConfig:
        """Return active policy configuration."""
        return self._config

    def list_connectors(self) -> list[GovernedConnector]:
        """Return sorted allowlisted connectors for API and CLI discovery."""
        return sorted(self._config.connectors.values(), key=lambda c: c.name)

    def evaluate(
        self,
        manifest: AppManifest,
        environment: EnvironmentName = "production",
    ) -> PolicyEvaluation:
        """Evaluate manifest rules and return blocking violations plus non-blocking warnings."""
        violations: list[PolicyViolation] = []
        warnings: list[PolicyViolation] = []

        self._check_owner(manifest, violations)
        self._check_ingress_and_sso(manifest, violations, warnings)
        self._check_budget(manifest, violations)
        self._check_database(manifest, environment, violations)
        self._check_connectors(manifest, violations)
        self._check_schedules(manifest, violations)
        self._check_env_vars(manifest, violations)

        return PolicyEvaluation(
            allowed=len(violations) == 0,
            environment=environment,
            violations=violations,
            warnings=warnings,
        )

    def _check_owner(self, manifest: AppManifest, violations: list[PolicyViolation]) -> None:
        if not manifest.owner.strip():
            violations.append(
                PolicyViolation(
                    code="MISSING_OWNER",
                    severity="error",
                    field="owner",
                    message="Every application must declare an accountable owner team or group.",
                )
            )

    def _check_ingress_and_sso(
        self,
        manifest: AppManifest,
        violations: list[PolicyViolation],
        warnings: list[PolicyViolation],
    ) -> None:
        if (
            self._config.require_sso_for_public_ingress
            and manifest.ingress.visibility == "public"
            and not manifest.sso.enabled
        ):
            violations.append(
                PolicyViolation(
                    code="PUBLIC_WITHOUT_SSO",
                    severity="error",
                    field="sso.enabled",
                    message="Public ingress requires SSO to be enabled at the platform gateway.",
                )
            )

        if manifest.sso.enabled and not manifest.sso.allowed_groups:
            warnings.append(
                PolicyViolation(
                    code="OPEN_SSO_GROUPS",
                    severity="warning",
                    field="sso.allowed_groups",
                    message="No SSO groups listed; all authenticated org users will have access.",
                )
            )

    def _check_budget(self, manifest: AppManifest, violations: list[PolicyViolation]) -> None:
        cap = manifest.budget.monthly_cap_usd
        if cap <= 0:
            violations.append(
                PolicyViolation(
                    code="INVALID_BUDGET_CAP",
                    severity="error",
                    field="budget.monthly_cap_usd",
                    message="Monthly budget cap must be greater than 0 USD.",
                )
            )
        elif cap > self._config.max_monthly_budget_usd:
            violations.append(
                PolicyViolation(
                    code="EXCESSIVE_BUDGET_CAP",
                    severity="error",
                    field="budget.monthly_cap_usd",
                    message=(
                        f"Monthly budget cap ({cap:.2f} USD) exceeds platform limit "
                        f"({self._config.max_monthly_budget_usd:.2f} USD)."
                    ),
                )
            )

    def _check_database(
        self,
        manifest: AppManifest,
        environment: EnvironmentName,
        violations: list[PolicyViolation],
    ) -> None:
        if (
            environment == "production"
            and self._config.require_isolated_database_in_prod
            and not manifest.database.isolated
        ):
            violations.append(
                PolicyViolation(
                    code="SHARED_DATABASE_IN_PROD",
                    severity="error",
                    field="database.isolated",
                    message="Production deployments must use an isolated per-app database.",
                )
            )

    def _check_connectors(self, manifest: AppManifest, violations: list[PolicyViolation]) -> None:
        seen_names: set[str] = set()
        for idx, connector in enumerate(manifest.connectors):
            field_prefix = f"connectors[{idx}]"
            if connector.name in seen_names:
                violations.append(
                    PolicyViolation(
                        code="DUPLICATE_CONNECTOR",
                        severity="error",
                        field=f"{field_prefix}.name",
                        message=f"Connector '{connector.name}' is declared more than once.",
                    )
                )
                continue
            seen_names.add(connector.name)

            allowed = self._config.connectors.get(connector.name)
            if allowed is None:
                violations.append(
                    PolicyViolation(
                        code="UNAPPROVED_CONNECTOR",
                        severity="error",
                        field=f"{field_prefix}.name",
                        message=f"Connector '{connector.name}' is not in the platform allowlist.",
                    )
                )
                continue

            if connector.protocol != allowed.protocol:
                violations.append(
                    PolicyViolation(
                        code="CONNECTOR_PROTOCOL_MISMATCH",
                        severity="error",
                        field=f"{field_prefix}.protocol",
                        message=(
                            f"Connector '{connector.name}' requires protocol "
                            f"'{allowed.protocol}', got '{connector.protocol}'."
                        ),
                    )
                )

            disallowed_scopes = [s for s in connector.scopes if s not in allowed.allowed_scopes]
            if disallowed_scopes:
                violations.append(
                    PolicyViolation(
                        code="CONNECTOR_SCOPE_DENIED",
                        severity="error",
                        field=f"{field_prefix}.scopes",
                        message=(
                            f"Connector '{connector.name}' does not permit scopes "
                            f"{disallowed_scopes}; allowed: {allowed.allowed_scopes}."
                        ),
                    )
                )

    def _check_schedules(self, manifest: AppManifest, violations: list[PolicyViolation]) -> None:
        if len(manifest.schedules) > self._config.max_schedules_per_app:
            violations.append(
                PolicyViolation(
                    code="TOO_MANY_SCHEDULES",
                    severity="error",
                    field="schedules",
                    message=(
                        f"Application declares {len(manifest.schedules)} schedules; "
                        f"platform maximum is {self._config.max_schedules_per_app}."
                    ),
                )
            )

        seen_names: set[str] = set()
        for idx, schedule in enumerate(manifest.schedules):
            field_prefix = f"schedules[{idx}]"
            if schedule.name in seen_names:
                violations.append(
                    PolicyViolation(
                        code="DUPLICATE_SCHEDULE_NAME",
                        severity="error",
                        field=f"{field_prefix}.name",
                        message=f"Schedule name '{schedule.name}' must be unique.",
                    )
                )
            seen_names.add(schedule.name)

            parts = schedule.cron.strip().split()
            if len(parts) != 5 or not all(CRON_FIELD_PATTERN.match(part) for part in parts):
                violations.append(
                    PolicyViolation(
                        code="INVALID_SCHEDULE_CRON",
                        severity="error",
                        field=f"{field_prefix}.cron",
                        message=(
                            f"Schedule '{schedule.name}' has invalid 5-field cron expression "
                            f"'{schedule.cron}'."
                        ),
                    )
                )

    def _check_env_vars(self, manifest: AppManifest, violations: list[PolicyViolation]) -> None:
        for idx, name in enumerate(manifest.env_vars):
            if "=" in name:
                violations.append(
                    PolicyViolation(
                        code="INLINE_SECRET_FORBIDDEN",
                        severity="error",
                        field=f"env_vars[{idx}]",
                        message=(
                            "Declare environment variable names only; "
                            "never store inline values or secrets in idp.yaml."
                        ),
                    )
                )
            elif not ENV_NAME_PATTERN.match(name):
                violations.append(
                    PolicyViolation(
                        code="INVALID_ENV_VAR_NAME",
                        severity="error",
                        field=f"env_vars[{idx}]",
                        message=(
                            f"Environment variable '{name}' must use UPPER_SNAKE_CASE naming."
                        ),
                    )
                )
