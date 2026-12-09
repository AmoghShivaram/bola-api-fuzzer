"""Bundled Vulnerable Demo Target for BOLA API Fuzzer.

Contains:
- 2 intentional BOLA endpoints: GET /items/{item_id}, DELETE /items/{item_id}
- 2 properly protected endpoints: GET /secure/items/{item_id}, DELETE /secure/items/{item_id}
"""

from __future__ import annotations

from typing import Any

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

SECRET = "demo-bola-secret"
app = FastAPI(title="BOLA Demo Target", version="0.1.0")

_ITEMS: dict[int, dict[str, Any]] = {}
_NEXT_ID = 1


class ItemCreate(BaseModel):
    name: str
    value: int = 0


def get_current_user(authorization: str = Header(...)) -> str:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, SECRET, algorithms=["HS256"])
        return str(payload["sub"])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail="Invalid token") from exc


@app.post("/items", status_code=201)
def create_item(item: ItemCreate, user: str = Depends(get_current_user)) -> dict[str, Any]:
    global _NEXT_ID
    item_id = _NEXT_ID
    _NEXT_ID += 1
    record = {"id": item_id, "owner": user, "name": item.name, "value": item.value}
    _ITEMS[item_id] = record
    return record


# --- Intentional BOLA endpoints (missing ownership check) ---
@app.get("/items/{item_id}")
def get_item_vulnerable(item_id: int, user: str = Depends(get_current_user)) -> dict[str, Any]:
    record = _ITEMS.get(item_id)
    if not record:
        raise HTTPException(status_code=404, detail="Not found")
    return record


@app.delete("/items/{item_id}", status_code=204)
def delete_item_vulnerable(item_id: int, user: str = Depends(get_current_user)) -> None:
    if item_id not in _ITEMS:
        raise HTTPException(status_code=404, detail="Not found")
    del _ITEMS[item_id]


# --- Properly protected endpoints (enforces owner == user) ---
@app.get("/secure/items/{item_id}")
def get_item_secure(item_id: int, user: str = Depends(get_current_user)) -> dict[str, Any]:
    record = _ITEMS.get(item_id)
    if not record:
        raise HTTPException(status_code=404, detail="Not found")
    if record["owner"] != user:
        raise HTTPException(status_code=403, detail="Forbidden")
    return record


@app.delete("/secure/items/{item_id}", status_code=204)
def delete_item_secure(item_id: int, user: str = Depends(get_current_user)) -> None:
    record = _ITEMS.get(item_id)
    if not record:
        raise HTTPException(status_code=404, detail="Not found")
    if record["owner"] != user:
        raise HTTPException(status_code=403, detail="Forbidden")
    del _ITEMS[item_id]
