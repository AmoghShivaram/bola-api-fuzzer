"""Schemathesis-driven OpenAPI discovery and cross-tenant BOLA scanner."""

from __future__ import annotations

import re
from typing import Any

import schemathesis
from schemathesis.core.result import Ok

from fuzzer.bola_plugin import BolaFinding, compute_cvss_for_bola
from fuzzer.jwt_swapper import TenantContext, swap_authorization_header

_PATH_PARAM_RE = re.compile(r"\{([^{}]+)\}")
_METHOD_ORDER = {"GET": 0, "PUT": 1, "PATCH": 2, "DELETE": 3}


def _resolve_schema_ref(schema_obj: dict[str, Any], openapi_doc: dict[str, Any]) -> dict[str, Any]:
    """Resolve a local JSON Schema $ref pointer against OpenAPI components."""
    ref = schema_obj.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return schema_obj
    current: Any = openapi_doc
    for part in ref[2:].split("/"):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return schema_obj
    return current if isinstance(current, dict) else schema_obj


def _sample_value(prop_schema: dict[str, Any], openapi_doc: dict[str, Any]) -> Any:
    """Return a minimal valid sample value for a JSON Schema property."""
    resolved = _resolve_schema_ref(prop_schema, openapi_doc)
    if "example" in resolved:
        return resolved["example"]
    if "default" in resolved:
        return resolved["default"]
    if "enum" in resolved and resolved["enum"]:
        return resolved["enum"][0]

    schema_type = resolved.get("type")
    if not schema_type and "anyOf" in resolved:
        for branch in resolved["anyOf"]:
            branch_res = _resolve_schema_ref(branch, openapi_doc)
            if branch_res.get("type") != "null":
                return _sample_value(branch_res, openapi_doc)

    if schema_type == "integer":
        return 1
    if schema_type == "number":
        return 1.0
    if schema_type == "boolean":
        return True
    if schema_type == "array":
        return []
    if schema_type == "object":
        return _build_object_sample(resolved, openapi_doc)
    return "probe"


def _build_object_sample(obj_schema: dict[str, Any], openapi_doc: dict[str, Any]) -> dict[str, Any]:
    """Build a minimal JSON payload matching required properties in an OpenAPI object schema."""
    resolved = _resolve_schema_ref(obj_schema, openapi_doc)
    properties = resolved.get("properties", {})
    payload: dict[str, Any] = {}
    for name, prop_schema in properties.items():
        if isinstance(prop_schema, dict):
            payload[name] = _sample_value(prop_schema, openapi_doc)
    return payload


def _extract_post_body_from_openapi(openapi_doc: dict[str, Any], path: str) -> dict[str, Any]:
    """Extract a minimal valid JSON request body for a POST operation from OpenAPI."""
    path_item = openapi_doc.get("paths", {}).get(path, {})
    post_op = path_item.get("post", {})
    content = post_op.get("requestBody", {}).get("content", {})
    json_media = content.get("application/json", {})
    body_schema = json_media.get("schema", {})
    if not isinstance(body_schema, dict) or not body_schema:
        return {}
    return _build_object_sample(body_schema, openapi_doc)


def discover_parameterized_operations(
    app: Any,
    schema_path: str = "/openapi.json",
) -> list[tuple[str, str]]:
    """Return sorted (METHOD, path) tuples for parameterized OpenAPI endpoints."""
    schema = schemathesis.openapi.from_asgi(schema_path, app)
    discovered: list[tuple[str, str]] = []
    for result in schema.get_all_operations():
        if isinstance(result, Ok):
            op = result.ok()
            method = op.method.upper()
            if method in _METHOD_ORDER and _PATH_PARAM_RE.search(op.path):
                discovered.append((method, op.path))
    discovered.sort(key=lambda item: (_METHOD_ORDER.get(item[0], 99), item[1]))
    return discovered


def _seed_owner_resource(
    create_op: Any,
    owner: TenantContext,
    body: dict[str, Any],
) -> str:
    """Create a fresh owner-scoped resource via a Schemathesis Case and return its ID."""
    create_case = (
        create_op.Case(body=body, media_type="application/json")
        if body
        else create_op.Case()
    )
    resp = create_case.call(headers=swap_authorization_header({}, owner))
    if not (200 <= resp.status_code < 300):
        raise RuntimeError(
            f"Failed to seed owner resource via {create_op.method.upper()} {create_op.path}: HTTP {resp.status_code}"
        )
    data = resp.json()
    for key in ("id", "item_id", "resource_id"):
        if key in data:
            return str(data[key])
    raise RuntimeError(f"Seed response JSON did not include a resource ID key: {data}")


def scan_openapi_with_schemathesis(
    app: Any,
    owner: TenantContext,
    attacker: TenantContext,
    create_path: str = "/items",
    base_url: str = "http://localhost:8000",
    schema_path: str = "/openapi.json",
) -> list[BolaFinding]:
    """Scan parameterized OpenAPI routes discovered via Schemathesis for cross-tenant BOLA."""
    schema = schemathesis.openapi.from_asgi(schema_path, app)
    openapi_doc = app.openapi()

    create_op = None
    target_ops: list[Any] = []
    for result in schema.get_all_operations():
        if not isinstance(result, Ok):
            continue
        op = result.ok()
        method = op.method.upper()
        if method == "POST" and op.path == create_path:
            create_op = op
        elif method in _METHOD_ORDER and len(_PATH_PARAM_RE.findall(op.path)) == 1:
            target_ops.append(op)

    if create_op is None:
        raise RuntimeError(f"POST {create_path} operation not found in OpenAPI schema")

    seed_body = _extract_post_body_from_openapi(openapi_doc, create_path)
    target_ops.sort(key=lambda op: (_METHOD_ORDER.get(op.method.upper(), 99), op.path))

    findings: list[BolaFinding] = []
    for op in target_ops:
        resource_id = _seed_owner_resource(create_op, owner, seed_body)
        param_name = _PATH_PARAM_RE.findall(op.path)[0]
        method = op.method.upper()
        resolved_path = op.path.replace(f"{{{param_name}}}", resource_id)

        case = op.Case(path_parameters={param_name: resource_id})
        owner_headers = swap_authorization_header({}, owner)
        resp = case.call(headers=swap_authorization_header(owner_headers, attacker))

        if 200 <= resp.status_code < 300:
            cvss_score, severity = compute_cvss_for_bola(method)
            findings.append(
                BolaFinding(
                    endpoint=resolved_path,
                    method=method,
                    resource_id=resource_id,
                    owner_user=owner.user_id,
                    attacker_user=attacker.user_id,
                    status_code=resp.status_code,
                    cvss_score=cvss_score,
                    severity=severity,
                    curl_command=(
                        f"curl -s -X {method} "
                        f"-H 'Authorization: Bearer {attacker.token}' "
                        f"{base_url.rstrip('/')}{resolved_path}"
                    ),
                )
            )

    return findings
