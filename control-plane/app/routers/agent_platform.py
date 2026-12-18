"""
API dla AgentPlatform (sąsiedni projekt: agenci i workflow korzystające z narzędzi MCP).

AgentPlatform uwierzytelnia się tokenem serwisowym AGENTIS_AGENT_TOKEN i dostaje
rolę `agent` — wyłącznie odczyt listy runtime'ów / serwerów zewnętrznych oraz danych
połączenia (URL wewnętrzny + token MCP). Bez lifecycle, bez UI, bez admina.

AGENTIS_AGENT_RUNTIMES (id lub nazwy, po przecinku) zawęża, które runtime'y
AgentPlatform w ogóle widzi. Puste = wszystkie.
"""
import json
import os
from typing import Any

from fastapi import APIRouter, HTTPException

from .. import queries as sql
from .. import store
from ..auth import current_user
from ..services import _runtime_internal_base

router = APIRouter()

AGENT_ROLE = "agent"
_ALLOWED_RUNTIMES = {v.strip() for v in os.getenv("AGENTIS_AGENT_RUNTIMES", "").split(",") if v.strip()}


def _role() -> str:
    return (current_user.get() or {}).get("role", "")


def agent_can_see(runtime: dict[str, Any]) -> bool:
    """Dla roli `agent` stosuje allowlistę; inne role widzą wszystko jak dotąd."""
    if _role() != AGENT_ROLE or not _ALLOWED_RUNTIMES:
        return True
    return bool({str(runtime.get("id", "")), str(runtime.get("name", ""))} & _ALLOWED_RUNTIMES)


def _require_connection_access() -> None:
    if _role() not in ("admin", AGENT_ROLE):
        raise HTTPException(status_code=403, detail="Dane połączenia dostępne tylko dla admina i AgentPlatform")


@router.get("/api/runtimes/{runtime_id}/connection")
def runtime_connection(runtime_id: str):
    _require_connection_access()
    runtime = store.one(sql.SELECT_RUNTIME_BY_ID, (runtime_id,))
    if not runtime or not agent_can_see(runtime):
        raise HTTPException(status_code=404, detail="Runtime not found")
    actor = (current_user.get() or {}).get("username", "?")
    store.audit(actor, "runtime_connection_read", "runtime", runtime_id, {})
    return {
        "runtime_id": runtime_id,
        "internal_url": f"{_runtime_internal_base(runtime)}/mcp",
        "auth_token": runtime.get("mcp_auth_token") or "",
    }


_EXTERNAL_HIDDEN = ("auth_token",)


@router.get("/api/external-mcp")
def list_external_mcp():
    out = []
    for r in store.rows("SELECT * FROM external_mcp_servers ORDER BY name"):
        item = {k: v for k, v in r.items() if k not in _EXTERNAL_HIDDEN and k != "tools_json"}
        try:
            item["tools"] = json.loads(r.get("tools_json") or "[]")
        except ValueError:
            item["tools"] = []
        out.append(item)
    return out


@router.get("/api/external-mcp/{server_id}/connection")
def external_mcp_connection(server_id: str):
    _require_connection_access()
    server = store.one("SELECT * FROM external_mcp_servers WHERE id = ?", (server_id,))
    if not server:
        raise HTTPException(status_code=404, detail="External MCP server not found")
    return {"server_id": server_id, "endpoint_url": server.get("endpoint_url") or "",
            "auth_type": server.get("auth_type") or "none", "auth_token": server.get("auth_token") or ""}
