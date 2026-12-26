"""Integration tests verifying 100% BOLA detection on vulnerable endpoints and 0 false positives on secure ones."""

from pathlib import Path

from fastapi.testclient import TestClient

from demo_target.vulnerable_app import app
from fuzzer.bola_plugin import scan_target_app
from fuzzer.cvss_report import generate_html_report
from fuzzer.jwt_swapper import TenantContext, mint_demo_jwt


def test_bola_detection_and_report_generation(tmp_path: Path):
    client = TestClient(app)
    user_a = TenantContext(user_id="alice", token=mint_demo_jwt("alice"))
    user_b = TenantContext(user_id="bob", token=mint_demo_jwt("bob"))

    findings = scan_target_app(client, owner=user_a, attacker=user_b)

    endpoints = {(f.method, f.endpoint.rsplit("/", 1)[0] + "/{id}") for f in findings}
    assert ("GET", "/items/{id}") in endpoints
    assert ("DELETE", "/items/{id}") in endpoints
    assert ("GET", "/secure/items/{id}") not in endpoints
    assert ("DELETE", "/secure/items/{id}") not in endpoints
    assert len(findings) == 2

    report_file = generate_html_report(findings, output_path=tmp_path / "report.html")
    assert report_file.exists()
    html = report_file.read_text(encoding="utf-8")
    assert "OWASP API1:2023" in html
    assert "CVSS" in html
    assert "8.1" in html
    assert "6.5" in html
    assert "alice" in html
    assert "bob" in html


def test_schemathesis_openapi_bola_scan():
    from fuzzer.schemathesis_scanner import (
        discover_parameterized_operations,
        scan_openapi_with_schemathesis,
    )

    discovered = discover_parameterized_operations(app)
    assert ("GET", "/items/{item_id}") in discovered
    assert ("DELETE", "/items/{item_id}") in discovered
    assert ("GET", "/secure/items/{item_id}") in discovered
    assert ("DELETE", "/secure/items/{item_id}") in discovered

    user_a = TenantContext(user_id="alice", token=mint_demo_jwt("alice"))
    user_b = TenantContext(user_id="bob", token=mint_demo_jwt("bob"))

    findings = scan_openapi_with_schemathesis(app, owner=user_a, attacker=user_b)
    endpoints = {(f.method, f.endpoint.rsplit("/", 1)[0] + "/{id}") for f in findings}
    assert ("GET", "/items/{id}") in endpoints
    assert ("DELETE", "/items/{id}") in endpoints
    assert ("GET", "/secure/items/{id}") not in endpoints
    assert ("DELETE", "/secure/items/{id}") not in endpoints
    assert len(findings) == 2


def test_html_report_escapes_untrusted_values(tmp_path: Path):
    from fuzzer.bola_plugin import BolaFinding

    malicious = [
        BolaFinding(
            endpoint="/items/<script>alert(1)</script>",
            method="GET",
            resource_id="99",
            owner_user="alice",
            attacker_user="bob",
            status_code=200,
            cvss_score=6.5,
            severity="MEDIUM",
            curl_command="curl http://localhost:8000/items/<b>99</b>",
        )
    ]
    out = generate_html_report(
        malicious,
        output_path=tmp_path / "escaped.html",
        target_name="<img src=x onerror=alert(1)>",
    )
    html = out.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x onerror=alert(1)>" not in html
