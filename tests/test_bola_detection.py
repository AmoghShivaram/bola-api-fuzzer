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
