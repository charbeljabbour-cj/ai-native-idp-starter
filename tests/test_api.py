from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from idp_starter.api import create_app
from idp_starter.service import ControlPlaneService

BUILDER = {"X-IDP-Subject": "avery.builder", "X-IDP-Roles": "builder"}
VIEWER = {"X-IDP-Subject": "sam.viewer", "X-IDP-Roles": "viewer"}


@pytest.fixture
def client(service: ControlPlaneService) -> TestClient:
    return TestClient(create_app(service=service))


def test_health_and_connector_catalog(client: TestClient) -> None:
    assert client.get("/health").json()["status"] == "ok"
    names = [c["name"] for c in client.get("/v1/connectors").json()]
    assert "erp-ledger" in names and names == sorted(names)


def test_identity_header_is_required(client: TestClient, example_yaml: str) -> None:
    resp = client.post("/v1/validate", json={"manifest_yaml": example_yaml})
    assert resp.status_code == 401
    bad_role = {"X-IDP-Subject": "x", "X-IDP-Roles": "root"}
    assert (
        client.post(
            "/v1/validate", json={"manifest_yaml": example_yaml}, headers=bad_role
        ).status_code
        == 401
    )


def test_deploy_status_and_error_mapping(
    client: TestClient, example_yaml: str, rejected_yaml: str
) -> None:
    body = {"manifest_yaml": example_yaml, "git_sha": "abc1234"}
    resp = client.post("/v1/apps/expense-tracker/deploy", json=body, headers=BUILDER)
    assert resp.status_code == 201
    assert resp.json()["version"] == 1

    assert (
        client.post("/v1/apps/expense-tracker/deploy", json=body, headers=VIEWER).status_code == 403
    )
    assert client.post("/v1/apps/other-app/deploy", json=body, headers=BUILDER).status_code == 409

    rejected = client.post(
        "/v1/apps/shadow-report/deploy",
        json={"manifest_yaml": rejected_yaml, "git_sha": "abc1234"},
        headers=BUILDER,
    )
    assert rejected.status_code == 422
    assert not rejected.json()["evaluation"]["allowed"]

    status = client.get("/v1/apps/expense-tracker", headers=VIEWER)
    assert status.status_code == 200
    assert status.json()["active_release"]["version"] == 1
    assert client.get("/v1/apps/ghost-app", headers=VIEWER).status_code == 404

    bad_yaml = client.post("/v1/validate", json={"manifest_yaml": "- a"}, headers=VIEWER)
    assert bad_yaml.status_code == 400
