"""JWT Swapper for Multi-Tenant Auth-Replay."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import jwt


@dataclass(frozen=True)
class TenantContext:
    """Represents an authenticated tenant/user for cross-tenant replay."""

    user_id: str
    token: str

    @property
    def auth_header(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}


def mint_demo_jwt(user_id: str, secret: str = "demo-bola-secret", algorithm: str = "HS256") -> str:
    """Mint a deterministic demo JWT for testing multi-tenant endpoints."""
    payload: dict[str, Any] = {"sub": user_id, "role": "user"}
    token = jwt.encode(payload, secret, algorithm=algorithm)
    return token if isinstance(token, str) else token.decode("utf-8")


def swap_authorization_header(headers: dict[str, str] | None, target_tenant: TenantContext) -> dict[str, str]:
    """Return a copy of headers with Authorization replaced by target_tenant's JWT."""
    new_headers = dict(headers or {})
    new_headers["Authorization"] = f"Bearer {target_tenant.token}"
    return new_headers
