"""FastAPI REST Router for MalVim Persistent Threat Vault & SOAR Webhooks."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Response, status
from pydantic import BaseModel, Field

from ..db.vault import ThreatVault
from ..integrations.webhooks import WebhookDispatcher

logger = logging.getLogger("malvim.api.vault")

router = APIRouter(prefix="/vault", tags=["vault"])


class WebhookTriggerRequest(BaseModel):
    webhook_url: str | None = Field(default=None, description="Optional custom webhook destination URL")
    format_type: str | None = Field(default=None, description="Optional format: slack, discord, siem")


@router.get("")
async def list_vault_sessions(
    q: str = Query(default="", description="Search query across sample name, hashes, signatures, and IOCs"),
    severity: str | None = Query(default=None, description="Filter by verdict severity: MALICIOUS, SUSPICIOUS, CLEAN"),
    limit: int = Query(default=50, ge=1, le=200, description="Page limit"),
    offset: int = Query(default=0, ge=0, description="Page offset"),
) -> dict[str, Any]:
    """Retrieve indexed detonation sessions from the Threat Vault with search and pagination."""
    vault = ThreatVault.get_instance()
    entries, total = vault.list_entries(
        query=q,
        severity=severity,
        limit=limit,
        offset=offset,
    )
    return {
        "entries": [e.to_dict(include_bundle=False) for e in entries],
        "total": total,
        "limit": limit,
        "offset": offset,
        "stats": vault.get_stats(),
    }


@router.get("/stats")
async def get_vault_statistics() -> dict[str, Any]:
    """Retrieve aggregated threat intelligence metrics across all historical detonations."""
    vault = ThreatVault.get_instance()
    return vault.get_stats()


@router.get("/{session_id}")
async def get_vault_session(session_id: str) -> dict[str, Any]:
    """Retrieve full historical detonation record including rehydratable bundle."""
    vault = ThreatVault.get_instance()
    entry = vault.get_entry(session_id, include_bundle=True)
    if not entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detonation record {session_id} not found in Threat Vault",
        )
    return entry.to_dict(include_bundle=True)


@router.delete("/{session_id}")
async def delete_vault_session(session_id: str) -> dict[str, Any]:
    """Remove a detonation session record from the Threat Vault."""
    vault = ThreatVault.get_instance()
    success = vault.delete_entry(session_id)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detonation record {session_id} not found",
        )
    return {"status": "deleted", "session_id": session_id}


@router.post("/{session_id}/webhook")
async def trigger_vault_webhook(
    session_id: str,
    req: WebhookTriggerRequest | None = None,
) -> dict[str, Any]:
    """Manually test or dispatch SOAR/SIEM webhook notification for an archived session."""
    vault = ThreatVault.get_instance()
    entry = vault.get_entry(session_id, include_bundle=True)
    if not entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detonation record {session_id} not found in Threat Vault",
        )

    target_url = req.webhook_url if req else None
    target_format = req.format_type if req else None

    success = await WebhookDispatcher.send_webhook(
        entry=entry,
        webhook_url=target_url,
        format_type=target_format,
    )
    return {
        "status": "delivered" if success else "failed",
        "session_id": session_id,
        "delivered": success,
        "target_url": target_url or "configured_default",
    }
