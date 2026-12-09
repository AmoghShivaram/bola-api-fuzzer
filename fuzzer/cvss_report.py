"""Interactive HTML CVSS v3.1 Report Generator."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from fuzzer.bola_plugin import BolaFinding


def generate_html_report(
    findings: list[BolaFinding],
    output_path: str | Path = "report.html",
    target_name: str = "demo_target",
) -> Path:
    """Render a searchable, severity-badged single-file HTML CVSS report."""
    templates_dir = Path(__file__).resolve().parent.parent / "templates"
    env = Environment(
        loader=FileSystemLoader(str(templates_dir)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("report.html")
    rendered = template.render(
        target_name=target_name,
        total=len(findings),
        findings=[asdict(f) for f in findings],
    )
    out = Path(output_path)
    out.write_text(rendered, encoding="utf-8")
    return out
