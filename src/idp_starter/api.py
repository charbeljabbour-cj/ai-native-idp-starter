"""FastAPI Control Plane exposing the same service used by the CLI.

Identity headers (`X-IDP-Subject`, `X-IDP-Roles`) are expected to be injected by a trusted SSO
gateway (for example an OIDC reverse proxy) that strips any client-supplied copies. The API
never authenticates users itself; it only authorises the principal it is handed.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from idp_starter import __version__
from idp_starter.config import PlatformSettings
from idp_starter.manifest import EnvironmentName, ManifestParseError
from idp_starter.policy import GovernedConnector, PolicyConfig, PolicyEngine
from idp_starter.rbac import PermissionDeniedError, Principal, parse_roles
from idp_starter.service import (
    DEFAULT_PREVIEW_TTL_HOURS,
    AppStatus,
    ControlPlaneService,
    InvalidStateError,
    PolicyRejectedError,
    PromoteOutcome,
    ResourceNotFoundError,
    ValidationOutcome,
)
from idp_starter.store import AuditEntry, ControlPlaneStore, PreviewRecord, ReleaseRecord


class ValidateRequest(BaseModel):
    manifest_yaml: str
    environment: EnvironmentName = "production"


class DeployRequest(BaseModel):
    manifest_yaml: str
    git_sha: str


class PreviewRequest(BaseModel):
    manifest_yaml: str
    pr_number: int
    branch: str
    git_sha: str
    ttl_hours: int = Field(default=DEFAULT_PREVIEW_TTL_HOURS)


class RollbackRequest(BaseModel):
    to_version: int | None = None


class AuditResponse(BaseModel):
    entries: list[AuditEntry]
    chain_valid: bool


def get_principal(
    x_idp_subject: Annotated[str | None, Header()] = None,
    x_idp_roles: Annotated[str, Header()] = "",
) -> Principal:
    """Build the caller principal from gateway-injected identity headers."""
    if not x_idp_subject:
        raise HTTPException(status_code=401, detail="Missing X-IDP-Subject identity header.")
    try:
        return Principal(subject=x_idp_subject, roles=parse_roles(x_idp_roles))
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


PrincipalDep = Annotated[Principal, Depends(get_principal)]


def create_app(
    settings: PlatformSettings | None = None,
    service: ControlPlaneService | None = None,
) -> FastAPI:
    """Application factory; pass a service to inject a test store or clock."""
    cfg = settings or PlatformSettings.from_env()
    svc = service or ControlPlaneService(
        ControlPlaneStore(cfg.db_path),
        PolicyEngine(PolicyConfig(max_monthly_budget_usd=cfg.max_monthly_budget_usd)),
    )
    app = FastAPI(title="AI-native IDP Control Plane", version=__version__)

    @app.exception_handler(PolicyRejectedError)
    async def _policy_handler(_: Request, exc: PolicyRejectedError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"detail": str(exc), "evaluation": exc.evaluation.model_dump(mode="json")},
        )

    @app.exception_handler(PermissionDeniedError)
    async def _denied_handler(_: Request, exc: PermissionDeniedError) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": str(exc)})

    @app.exception_handler(ResourceNotFoundError)
    async def _missing_handler(_: Request, exc: ResourceNotFoundError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(InvalidStateError)
    async def _state_handler(_: Request, exc: InvalidStateError) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(ManifestParseError)
    async def _parse_handler(_: Request, exc: ManifestParseError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/v1/connectors")
    def connectors() -> list[GovernedConnector]:
        return svc.list_connectors()

    @app.post("/v1/validate")
    def validate(body: ValidateRequest, principal: PrincipalDep) -> ValidationOutcome:
        return svc.validate_manifest(body.manifest_yaml, principal, environment=body.environment)

    @app.post("/v1/apps/{app_name}/deploy", status_code=201)
    def deploy(app_name: str, body: DeployRequest, principal: PrincipalDep) -> ReleaseRecord:
        return svc.deploy(
            manifest_yaml=body.manifest_yaml,
            git_sha=body.git_sha,
            principal=principal,
            expected_app_name=app_name,
        )

    @app.post("/v1/apps/{app_name}/previews", status_code=201)
    def preview(app_name: str, body: PreviewRequest, principal: PrincipalDep) -> PreviewRecord:
        return svc.create_preview(
            manifest_yaml=body.manifest_yaml,
            pr_number=body.pr_number,
            branch=body.branch,
            git_sha=body.git_sha,
            principal=principal,
            ttl_hours=body.ttl_hours,
            expected_app_name=app_name,
        )

    @app.post("/v1/previews/{preview_id}/promote")
    def promote(preview_id: str, principal: PrincipalDep) -> PromoteOutcome:
        return svc.promote_preview(preview_id=preview_id, principal=principal)

    @app.delete("/v1/previews/{preview_id}")
    def teardown(preview_id: str, principal: PrincipalDep) -> PreviewRecord:
        return svc.teardown_preview(preview_id=preview_id, principal=principal)

    @app.post("/v1/previews:expire")
    def expire(principal: PrincipalDep) -> list[PreviewRecord]:
        return svc.expire_previews(principal=principal)

    @app.post("/v1/apps/{app_name}/rollback", status_code=201)
    def rollback(app_name: str, body: RollbackRequest, principal: PrincipalDep) -> ReleaseRecord:
        return svc.rollback(app_name=app_name, principal=principal, to_version=body.to_version)

    @app.get("/v1/apps/{app_name}")
    def status(app_name: str, principal: PrincipalDep) -> AppStatus:
        return svc.get_status(app_name, principal)

    @app.get("/v1/apps/{app_name}/audit")
    def audit(app_name: str, principal: PrincipalDep) -> AuditResponse:
        entries, valid = svc.list_audit_events(app_name, principal)
        return AuditResponse(entries=entries, chain_valid=valid)

    return app
