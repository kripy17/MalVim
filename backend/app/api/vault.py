"""FastAPI REST Router for MalVim Persistent Threat Vault & SOAR Webhooks."""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from ..core.config import settings
from ..core.auth import User, require_admin, require_analyst
from ..db.audit import AuditLogger
from ..db.vault import ThreatVault
from ..db.vault_search import get_session_cross_pivots, search_vault_cross_pivots
from ..integrations.webhooks import WebhookDispatcher
from ..reporting.case_bundle import (
    MAX_BUNDLE_UPLOAD_BYTES,
    import_case_bundle,
    resolve_contained_path,
    validate_safe_session_id,
    verify_case_bundle,
)

logger = logging.getLogger("malvim.api.vault")

router = APIRouter(
    prefix="/vault",
    tags=["vault"],
    dependencies=[Depends(require_analyst)],
)


def _validated_session_dir(session_id: str) -> tuple[str, Path]:
    """Validate session_id syntax and resolve its directory strictly inside SESSIONS_DIR."""
    try:
        clean_id = validate_safe_session_id(session_id)
        session_dir = resolve_contained_path(settings.SESSIONS_DIR, clean_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    return clean_id, session_dir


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


@router.get("/search")
async def search_vault_indicators(
    q: str = Query(..., description="Indicator value to search across vault history"),
    type: str = Query(default="all", description="Indicator type: all, hash, ip, domain, url, mutex, ja3, registry"),
    limit: int = Query(default=50, ge=1, le=200, description="Maximum number of matches to return"),
) -> dict[str, Any]:
    """Execute high-velocity indexed indicator search across historical vault detonations."""
    matches = search_vault_cross_pivots(query=q, ioc_type=type, limit=limit)
    return {
        "query": q,
        "type": type,
        "count": len(matches),
        "matches": [m.to_dict() for m in matches],
    }


@router.get("/cross_pivots/{session_id}")
async def get_session_indicators_cross_pivots(
    session_id: str,
    limit: int = Query(default=50, ge=1, le=200, description="Maximum number of cross-pivot linkages"),
) -> dict[str, Any]:
    """Retrieve all cross-session indicator linkages for a specific detonation session."""
    pivots = get_session_cross_pivots(session_id=session_id, limit=limit)
    return {
        "session_id": session_id,
        "count": len(pivots),
        "pivots": pivots,
    }


class RetroHuntApiRequest(BaseModel):
    rule_type: str = Field(default="sigma", description="Rule type: sigma or yara")
    rule_content: str = Field(..., description="YAML Sigma rule or YARA rule text")
    max_sessions: int = Field(default=200, ge=1, le=1000, description="Max historical sessions to scan")


@router.post("/retro_hunt")
async def execute_vault_retro_hunt(
    payload: RetroHuntApiRequest,
) -> dict[str, Any]:
    """Execute ad-hoc Sigma or YARA detection rule scan across historical Threat Vault runs."""
    from ..analysis.retro_hunter import RetroHunter
    try:
        if payload.rule_type.lower() == "yara":
            res = RetroHunter.hunt_yara(payload.rule_content, limit_sessions=payload.max_sessions)
        else:
            res = RetroHunter.hunt_sigma(payload.rule_content, limit_sessions=payload.max_sessions)
        return res.to_dict()
    except ValueError as val_err:
        raise HTTPException(status_code=400, detail=str(val_err))
    except Exception as exc:
        logger.exception("Retro-hunt failed: %s", exc)
        raise HTTPException(status_code=500, detail=f"Retro-hunt execution error: {exc}")


@router.get("/retro_hunt/history")
async def get_retro_hunt_history(
    limit: int = Query(default=50, ge=1, le=200, description="Max past hunts to return"),
) -> dict[str, Any]:
    """Retrieve history of past retrospective threat hunts."""
    vault = ThreatVault.get_instance()
    history = vault.get_retro_hunt_history(limit=limit)
    return {
        "history": history,
        "count": len(history),
    }


@router.delete("/retro_hunt/history")
async def clear_retro_hunt_history_endpoint(
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Clear historical retrospective threat hunt logs."""
    vault = ThreatVault.get_instance()
    deleted_count = vault.clear_retro_hunt_history()
    return {
        "status": "success",
        "deleted_count": deleted_count,
        "message": f"Cleared {deleted_count} retrospective threat hunt records.",
    }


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


@router.get("/{session_id}/screenshot")
async def get_vault_session_screenshot(session_id: str) -> Response:
    """Retrieve historical guest desktop screenshot or synthetic frame for vault session."""
    from ..api.sessions import get_manager, get_historical_or_fallback_screenshot, get_session_screenshot
    manager = get_manager()
    session = manager.get_session(session_id)
    if session:
        return await get_session_screenshot(session_id)
    return get_historical_or_fallback_screenshot(session_id, manager)


@router.get("/{session_id}/sample")
async def get_vault_session_sample(session_id: str) -> Response:
    """Download original sample binary from active memory, session directory, or vault bundle."""
    from ..api.sessions import get_manager

    # 1. Check active memory in SessionManager
    manager = get_manager()
    live_session = manager.get_session(session_id)
    if live_session:
        sample_name = getattr(live_session, "sample_name", None) or "sample.bin"
        if getattr(live_session, "sample_bytes", None):
            return Response(
                content=live_session.sample_bytes,
                media_type="application/octet-stream",
                headers={"Content-Disposition": f'attachment; filename="{sample_name}"'},
            )
        if getattr(live_session, "config", None) and getattr(live_session.config, "sample_path", None):
            sp = Path(live_session.config.sample_path)
            if sp.is_file():
                return FileResponse(
                    path=sp,
                    media_type="application/octet-stream",
                    filename=sp.name,
                )

    # 2. Check ThreatVault record
    clean_sid, session_dir = _validated_session_dir(session_id)
    vault = ThreatVault.get_instance()
    entry = vault.get_entry(clean_sid, include_bundle=True)
    sample_name = entry.sample_name if entry else "sample.bin"

    # 3. Check session directory on disk
    if session_dir.exists() and session_dir.is_dir():
        # Check by known sample_name
        safe_sample_name = Path(sample_name).name if sample_name else ""
        if safe_sample_name:
            target_file = resolve_contained_path(session_dir, safe_sample_name)
            if target_file.is_file():
                return FileResponse(
                    path=target_file,
                    media_type="application/octet-stream",
                    filename=safe_sample_name,
                )

        # Enumerate candidate sample files in session_dir
        ignored_names = {
            "report.json", "report.html", "events.parquet", "network.parquet",
            "events.json", "network.json", "dns.log", "traffic.pcap", "screenshot.png",
            "qemu.log", "console.log", "mitre.json", "verdict.json", "notes.json",
        }
        for f in session_dir.iterdir():
            if f.is_file() and f.name not in ignored_names:
                if not f.name.endswith((".openware", ".sock", ".pid", ".lock", ".log")):
                    return FileResponse(
                        path=f,
                        media_type="application/octet-stream",
                        filename=f.name,
                    )

    # 4. Check if sample is archived inside .openware bundle
    openware_bundle = session_dir / f"{clean_sid}.openware"
    if openware_bundle.exists() and openware_bundle.is_file():
        import tarfile
        try:
            with tarfile.open(openware_bundle, "r:gz") as tf:
                for member in tf.getmembers():
                    if not member.isfile() or member.issym() or member.islnk():
                        continue
                    if ".." in member.name.split("/") or member.name.startswith("/"):
                        continue
                    if member.name.startswith("sample/") or member.name == sample_name:
                        if member.size < 0 or member.size > MAX_BUNDLE_UPLOAD_BYTES:
                            continue
                        extracted = tf.extractfile(member)
                        if extracted:
                            data = extracted.read(MAX_BUNDLE_UPLOAD_BYTES + 1)
                            if len(data) > MAX_BUNDLE_UPLOAD_BYTES:
                                continue
                            base_name = Path(member.name).name or sample_name
                            return Response(
                                content=data,
                                media_type="application/octet-stream",
                                headers={"Content-Disposition": f'attachment; filename="{base_name}"'},
                            )
        except Exception as exc:
            logger.debug("Failed extracting sample from .openware bundle: %s", exc)

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Sample binary for session {session_id} not found or has been purged",
    )


@router.delete("/clear")
async def clear_threat_vault_history(
    request: Request,
    older_than_days: int | None = Query(default=None, ge=1, description="Optional retention filter: clear sessions older than N days"),
    user: User = Depends(require_admin),
) -> dict[str, Any]:
    """Wipe Threat Vault database history and unlink associated on-disk artifacts (Administrator privileges required)."""
    import shutil

    vault = ThreatVault.get_instance()
    deleted_sids = vault.clear_entries(older_than_days=older_than_days)

    cleared_artifacts = 0
    if settings.SESSIONS_DIR.exists():
        for sid in deleted_sids:
            s_dir = settings.SESSIONS_DIR / sid
            if s_dir.exists() and s_dir.is_dir():
                try:
                    shutil.rmtree(s_dir)
                    cleared_artifacts += 1
                except Exception as e:
                    logger.warning("Failed to remove session dir %s: %s", s_dir, e)

    try:
        AuditLogger.get_instance().log(
            user_id=user.user_id,
            role=user.role,
            action="clear_vault",
            endpoint="/api/v1/vault/clear",
            status_code=200,
            ip_address=request.client.host if request.client else "",
        )
    except Exception as log_err:
        logger.debug("Failed logging clear_vault audit event: %s", log_err)

    return {
        "success": True,
        "cleared_count": len(deleted_sids),
        "cleared_session_ids": deleted_sids,
        "cleared_artifacts_count": cleared_artifacts,
        "older_than_days": older_than_days,
    }


@router.delete("/{session_id}")
async def delete_vault_session(
    session_id: str,
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Remove a detonation session record from the Threat Vault and clean up on-disk telemetry."""
    import shutil
    clean_sid, session_dir = _validated_session_dir(session_id)
    vault = ThreatVault.get_instance()
    success = vault.delete_entry(clean_sid)
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detonation record {clean_sid} not found",
        )
    # Also clean up on-disk session directory if present (strictly contained in SESSIONS_DIR)
    if session_dir.exists() and session_dir.is_dir():
        try:
            shutil.rmtree(session_dir)
        except Exception as exc:
            logger.warning("Could not delete session directory %s: %s", session_dir, exc)

    return {"status": "deleted", "session_id": clean_sid}


class BatchDeleteRequest(BaseModel):
    session_ids: list[str] = Field(..., min_length=1, max_length=500, description="List of session IDs to delete")


class BatchExportRequest(BaseModel):
    session_ids: list[str] = Field(..., min_length=1, max_length=500, description="List of session IDs to export")


@router.post("/batch_delete")
@router.post("/batch/delete")
async def batch_delete_vault_sessions(
    req: BatchDeleteRequest,
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Delete multiple detonation records and their on-disk telemetry concurrently."""
    import shutil
    vault = ThreatVault.get_instance()
    deleted: list[str] = []
    failed: list[str] = []

    for sid in req.session_ids:
        try:
            clean_sid = validate_safe_session_id(sid)
            s_dir = resolve_contained_path(settings.SESSIONS_DIR, clean_sid)
        except ValueError:
            failed.append(sid)
            continue

        if vault.delete_entry(clean_sid):
            deleted.append(clean_sid)
            if s_dir.exists() and s_dir.is_dir():
                try:
                    shutil.rmtree(s_dir)
                except Exception as exc:
                    logger.warning("Failed deleting session dir %s: %s", s_dir, exc)
        else:
            failed.append(sid)

    return {
        "status": "completed",
        "deleted_count": len(deleted),
        "deleted_sessions": deleted,
        "failed_sessions": failed,
    }


@router.post("/batch_export")
@router.post("/batch/export")
async def batch_export_vault_sessions(req: BatchExportRequest) -> Response:
    """Package multiple detonation session case bundles into a single combined ZIP archive."""
    import io
    import json
    import time
    import zipfile
    from ..reporting.case_bundle import build_case_bundle

    vault = ThreatVault.get_instance()
    zip_buffer = io.BytesIO()

    with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        manifest_entries: list[dict[str, Any]] = []

        for sid in req.session_ids:
            try:
                clean_sid = validate_safe_session_id(sid)
                session_dir = resolve_contained_path(settings.SESSIONS_DIR, clean_sid)
            except ValueError:
                manifest_entries.append({
                    "session_id": str(sid),
                    "sample_name": "invalid",
                    "verdict_severity": "INVALID",
                    "verdict_score": 0,
                    "bundled": False,
                })
                continue

            entry = vault.get_entry(clean_sid, include_bundle=True)

            # 1. If on-disk session directory exists, pack .openware bundle
            bundle_packed = False
            if session_dir.exists() and session_dir.is_dir():
                try:
                    openware_path = session_dir / f"{sid}.openware"
                    if not openware_path.exists():
                        openware_path = build_case_bundle(session_dir, sid)
                    if openware_path.exists():
                        zf.writestr(f"{sid}/{sid}.openware", openware_path.read_bytes())
                        bundle_packed = True
                except Exception as exc:
                    logger.warning("Could not build .openware bundle for %s: %s", sid, exc)

            # 2. If .openware bundle couldn't be built or session_dir missing, export report from vault entry
            if not bundle_packed and entry:
                report_content = json.dumps(entry.bundle or entry.to_dict(include_bundle=True), indent=2)
                zf.writestr(f"{sid}/report.json", report_content)
                meta_content = json.dumps(entry.to_dict(include_bundle=False), indent=2)
                zf.writestr(f"{sid}/metadata.json", meta_content)

            manifest_entries.append({
                "session_id": sid,
                "sample_name": entry.sample_name if entry else "unknown",
                "verdict_severity": entry.verdict_severity if entry else "UNKNOWN",
                "verdict_score": entry.verdict_score if entry else 0,
                "bundled": bundle_packed or bool(entry),
            })

        # Add top-level batch manifest
        batch_manifest = {
            "exported_at": time.time(),
            "exported_at_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "total_sessions": len(req.session_ids),
            "sessions": manifest_entries,
        }
        zf.writestr("batch_manifest.json", json.dumps(batch_manifest, indent=2))

    zip_bytes = zip_buffer.getvalue()
    export_filename = f"malvim_vault_batch_export_{int(time.time())}.zip"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{export_filename}"'},
    )


class PruneVaultRequest(BaseModel):
    clean_only: bool = Field(default=False, description="Prune only CLEAN / 0-threat sessions")
    orphans_only: bool = Field(default=False, description="Prune orphaned on-disk session directories")
    older_than_days: int | None = Field(default=None, ge=1, description="Prune sessions older than N days")


@router.post("/prune")
async def prune_vault_endpoint(
    req: PruneVaultRequest = PruneVaultRequest(),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Execute real Threat Vault maintenance: prune clean sessions, old sessions, or orphaned files."""
    import shutil
    import time
    vault = ThreatVault.get_instance()
    pruned_sessions: list[str] = []
    pruned_orphans: list[str] = []

    if req.orphans_only or not req.clean_only:
        # Check orphaned session dirs on disk that aren't in vault.db
        with vault._connect() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT session_id FROM sessions")
            known_ids = {row["session_id"] for row in cursor.fetchall()}

        if settings.SESSIONS_DIR.exists():
            for p in settings.SESSIONS_DIR.iterdir():
                if p.is_dir() and p.name not in known_ids and p.name.startswith("sess_"):
                    try:
                        shutil.rmtree(p)
                        pruned_orphans.append(p.name)
                    except Exception as e:
                        logger.warning("Failed removing orphaned session dir %s: %s", p, e)

    # Prune clean or old sessions from vault if requested
    if req.clean_only or req.older_than_days:
        with vault._connect() as conn:
            cursor = conn.cursor()
            query = "SELECT session_id, created_at, verdict_severity FROM sessions WHERE 1=1"
            params: list[Any] = []
            if req.clean_only:
                query += " AND UPPER(verdict_severity) = 'CLEAN'"
            if req.older_than_days:
                cutoff_ts = time.time() - (req.older_than_days * 86400)
                query += " AND created_at < ?"
                params.append(cutoff_ts)
            cursor.execute(query, params)
            to_delete = [row["session_id"] for row in cursor.fetchall()]

        for sid in to_delete:
            if vault.delete_entry(sid):
                pruned_sessions.append(sid)
                s_dir = settings.SESSIONS_DIR / sid
                if s_dir.exists() and s_dir.is_dir():
                    try:
                        shutil.rmtree(s_dir)
                    except Exception:
                        pass

    return {
        "status": "pruned",
        "pruned_sessions_count": len(pruned_sessions),
        "pruned_sessions": pruned_sessions,
        "pruned_orphans_count": len(pruned_orphans),
        "pruned_orphans": pruned_orphans,
    }


@router.post("/{session_id}/webhook")
async def trigger_vault_webhook(
    session_id: str,
    request: Request,
    req: WebhookTriggerRequest | None = None,
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Manually test or dispatch SOAR/SIEM webhook notification for an archived session."""
    from urllib.parse import urlparse
    from ..integrations.soar_forwarders import _validate_url

    vault = ThreatVault.get_instance()
    entry = vault.get_entry(session_id, include_bundle=True)
    if not entry:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detonation record {session_id} not found in Threat Vault",
        )

    target_url = req.webhook_url if req else None
    target_format = req.format_type if req else None
    effective_url = (target_url or settings.WEBHOOK_URL or "").strip()
    safe_host = (urlparse(effective_url).hostname or "unset") if effective_url else "unset"
    audit_endpoint = f"/api/v1/vault/{session_id}/webhook?host={safe_host}"

    def _audit_webhook(action: str, code: int) -> None:
        try:
            AuditLogger.get_instance().log(
                user_id=user.user_id if user else "analyst",
                role=user.role if user else "analyst",
                action=action,
                endpoint=audit_endpoint,
                status_code=code,
                ip_address=request.client.host if request.client else "",
            )
        except Exception as log_err:
            logger.debug("Failed logging webhook audit event: %s", log_err)

    if not effective_url:
        _audit_webhook("trigger_vault_webhook_invalid", 400)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Webhook URL is required (or configure MALVIM_WEBHOOK_URL).",
        )

    try:
        _validate_url(effective_url)
        success = await WebhookDispatcher.send_webhook(
            entry=entry,
            webhook_url=target_url,
            format_type=target_format,
            raise_on_invalid=True,
        )
    except ValueError as val_err:
        _audit_webhook("trigger_vault_webhook_blocked", 400)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    _audit_webhook("trigger_vault_webhook", 200 if success else 502)
    return {
        "status": "delivered" if success else "failed",
        "session_id": session_id,
        "delivered": success,
        "target_host": safe_host,
        "target_url": safe_host if target_url else "configured_default",
    }


@router.post("/import/bundle")
async def import_openware_bundle(
    request: Request,
    file: UploadFile = File(..., description="OpenWare case bundle archive (.openware)"),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Upload, cryptographically verify, and import a portable .openware case bundle."""
    client_ip = request.client.host if request.client else ""

    def _audit_import(action: str, status_code: int, session_id_tag: str = "") -> None:
        try:
            endpoint = "/api/v1/vault/import/bundle"
            if session_id_tag:
                endpoint = f"{endpoint}?session_id={session_id_tag}"
            AuditLogger.get_instance().log(
                user_id=user.user_id,
                role=user.role,
                action=action,
                endpoint=endpoint,
                status_code=status_code,
                ip_address=client_ip,
            )
        except Exception as log_err:
            logger.debug("Failed logging import audit event: %s", log_err)

    if not (file.filename and (file.filename.endswith(".openware") or file.filename.endswith(".tar.gz"))):
        _audit_import("import_case_bundle_rejected", 400)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file must have a .openware or .tar.gz extension",
        )

    chunks: list[bytes] = []
    total_size = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total_size += len(chunk)
        if total_size > MAX_BUNDLE_UPLOAD_BYTES:
            _audit_import("import_case_bundle_rejected_oversize", 413)
            raise HTTPException(
                status_code=getattr(status, "HTTP_413_CONTENT_TOO_LARGE", 413),
                detail=f"Case bundle upload exceeds maximum allowed size ({MAX_BUNDLE_UPLOAD_BYTES} bytes)",
            )
        chunks.append(chunk)

    content = b"".join(chunks)
    if not content:
        _audit_import("import_case_bundle_rejected", 400)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty")

    with tempfile.NamedTemporaryFile("wb", suffix=".openware", delete=False) as tmp_file:
        tmp_file.write(content)
        tmp_path = Path(tmp_file.name)

    try:
        sessions_dir = settings.SESSIONS_DIR
        sessions_dir.mkdir(parents=True, exist_ok=True)
        result = import_case_bundle(
            bundle_path=tmp_path,
            sessions_dir=sessions_dir,
            vault_db_path=settings.VAULT_DB_PATH,
        )
        _audit_import("import_case_bundle", 200, str(result.get("session_id", "")))
        return result
    except ValueError as val_err:
        _audit_import("import_case_bundle_rejected", 400)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))
    except Exception as exc:
        logger.exception("Failed to import .openware case bundle: %s", exc)
        _audit_import("import_case_bundle_error", 500)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Bundle import error: {exc}")
    finally:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except Exception:
            pass

