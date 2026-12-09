"""Multi-Tenant Auth-Replay BOLA Plugin & Schemathesis Check Hook."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from fuzzer.jwt_swapper import TenantContext, swap_authorization_header


@dataclass
class BolaFinding:
    """Confirmed OWASP API1:2023 BOLA/IDOR finding."""

    endpoint: str
    method: str
    resource_id: str
    owner_user: str
    attacker_user: str
    status_code: int
    cvss_score: float
    severity: str
    curl_command: str


def compute_cvss_for_bola(method: str) -> tuple[float, str]:
    """Compute CVSS v3.1 base score for BOLA/IDOR by HTTP method."""
    m = method.upper()
    if m in ("DELETE", "PUT", "PATCH"):
        return 8.1, "HIGH"
    if m == "GET":
        return 6.5, "MEDIUM"
    return 5.3, "MEDIUM"


def replay_cross_tenant(
    client: httpx.Client,
    method: str,
    path_template: str,
    resource_id: str,
    owner: TenantContext,
    attacker: TenantContext,
) -> BolaFinding | None:
    """Replay a request for `owner`'s resource using `attacker`'s JWT.

    Flags any 200/204 response as a confirmed OWASP API1:2023 BOLA/IDOR vulnerability.
    """
    target_path = path_template.replace("{id}", str(resource_id))
    headers = swap_authorization_header({}, attacker)
    resp = client.request(method.upper(), target_path, headers=headers)

    if resp.status_code in (200, 204):
        cvss_score, severity = compute_cvss_for_bola(method)
        curl_cmd = (
            f"curl -i -X {method.upper()} http://localhost:8000{target_path} "
            f'-H "Authorization: Bearer {attacker.token}"'
        )
        return BolaFinding(
            endpoint=target_path,
            method=method.upper(),
            resource_id=str(resource_id),
            owner_user=owner.user_id,
            attacker_user=attacker.user_id,
            status_code=resp.status_code,
            cvss_score=cvss_score,
            severity=severity,
            curl_command=curl_cmd,
        )
    return None


def scan_target_app(
    client: httpx.Client,
    owner: TenantContext,
    attacker: TenantContext,
    create_path: str = "/items",
    test_routes: list[tuple[str, str]] | None = None,
) -> list[BolaFinding]:
    """Create a resource as `owner`, then replay configured routes as `attacker`."""
    if test_routes is None:
        test_routes = [
            ("GET", "/items/{id}"),
            ("DELETE", "/items/{id}"),
            ("GET", "/secure/items/{id}"),
            ("DELETE", "/secure/items/{id}"),
        ]

    create_resp = client.post(
        create_path,
        json={"name": "tenant-a-secret-doc", "value": 42},
        headers=owner.auth_header,
    )
    create_resp.raise_for_status()
    resource_id = str(create_resp.json()["id"])

    findings: list[BolaFinding] = []
    for method, route in test_routes:
        finding = replay_cross_tenant(client, method, route, resource_id, owner, attacker)
        if finding is not None:
            findings.append(finding)
    return findings
