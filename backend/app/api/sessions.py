"""FastAPI REST & SSE Router for MalVim Hypervisor Sessions."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import uuid
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, WebSocket, WebSocketDisconnect, status
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, Field

from ..analysis.static_pipeline import analyze_sample
from ..core.auth import User, authenticate_websocket, require_analyst
from ..core.config import settings
from ..core.upload import read_bounded_request_body, read_bounded_upload, sanitize_upload_filename
from ..hypervisor.models import OSProfile, SessionConfig, SessionState, SessionStatus, recommended_ram_mb_for_profile
from ..hypervisor.session_manager import OS_BASE_IMAGES as OS_BASE_IMAGES, HypervisorError, HypervisorSession, SessionManager, resolve_os_base_image
from ..network.pcap_parser import parse_pcap_file
from ..telemetry.models import GuestEvent, NetworkSinkEntry
from ..telemetry.duckdb_engine import DuckDBAnalyticsEngine, SQL_PRESETS, export_session_to_parquet
from ..telemetry.ocsf_normalizer import events_to_ocsf, events_to_ocsf_ndjson
from ..telemetry.ecs_normalizer import events_to_ecs, events_to_ecs_ndjson
from ..reporting.stix_exporter import export_stix_json
from ..reporting.misp_exporter import export_misp_json
from ..reporting.openioc_exporter import export_openioc_xml
from ..reporting.case_bundle import build_case_bundle, resolve_contained_path, validate_safe_session_id
from ..integrations.soar_forwarders import forward_session_telemetry
from ..telemetry.annotations import AnalystNote, load_notes, save_note, delete_note, update_note
from ..analysis.malpedia import enrich_verdict_with_malpedia
from ..analysis.similarity import SimilarityHashes, compute_attack_sequence_hash
from ..db.vault_search import find_similar_sessions

logger = logging.getLogger("malvim.api.sessions")

router = APIRouter(
    prefix="/sessions",
    tags=["sessions"],
    dependencies=[Depends(require_analyst)],
)

# Dedicated WebSocket router so WS handshakes authenticate via authenticate_websocket()
# and close with WS 1008 policy violation instead of HTTP Request dependency injection.
ws_router = APIRouter(prefix="/sessions", tags=["sessions-ws"])


def _session_vnc_path(session_id: str, session: Any | None) -> str:
    """Return relative authenticated WebSocket proxy path when session has an active WS port."""
    ws_port = int(getattr(session, "ws_port", 0) or 0) if session is not None else 0
    return f"/api/v1/sessions/{session_id}/vnc" if ws_port > 0 else ""


def _validate_session_id_or_400(session_id: str) -> str:
    """Validate session_id syntax cleanly, returning HTTP 400 on invalid or traversal identifiers."""
    try:
        return validate_safe_session_id(session_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))


def _resolve_contained_session_dir(base_dir: Path, session_id: str) -> Path:
    """Validate session_id syntax and confirm resolved directory stays strictly inside base_dir."""
    clean_id = _validate_session_id_or_400(session_id)
    try:
        return resolve_contained_path(base_dir, clean_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

# Singleton session manager instance across API lifetime
_manager: SessionManager | None = None


def get_manager() -> SessionManager:
    global _manager
    if _manager is None:
        _manager = SessionManager()
    return _manager


def set_manager(manager: SessionManager) -> None:
    global _manager
    _manager = manager


def _audit_session_action(
    user: User | None,
    action: str,
    endpoint: str,
    status_code: int = 200,
    target_sha256: str | None = None,
) -> None:
    """Persist high-risk session operations into tamper-evident AuditLogger."""
    try:
        from ..db.audit import AuditLogger
        AuditLogger.get_instance().log(
            user_id=user.user_id if user else "analyst",
            role=user.role if user else "analyst",
            action=action,
            endpoint=endpoint,
            status_code=status_code,
            target_sha256=target_sha256,
        )
    except Exception as log_err:
        logger.debug("Failed logging %s audit event: %s", action, log_err)


def _normalize_os_profile(raw_profile: Any, default: str = "linux_alpine") -> str:
    """Normalize an OSProfile enum or raw string into canonical profile value (e.g. 'linux_ubuntu')."""
    if raw_profile is None:
        return default
    val = getattr(raw_profile, "value", raw_profile)
    text = str(val).strip().lower()
    if text.startswith("osprofile."):
        text = text.split(".", 1)[1]
    return text or default


def _normalize_trace_mode(raw_mode: str | None) -> str:
    """Validate and normalize requested telemetry trace mode."""
    val = (raw_mode or "strace").strip().lower()
    if val not in ("strace", "tracerless"):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid trace_mode '{raw_mode}'. Allowed: ['strace', 'tracerless']",
        )
    return val


def _resolve_network_mode(
    raw_mode: str | None,
    enable_network: bool,
    user: User,
    endpoint_path: str,
) -> str:
    """Validate network_mode with fail-closed server opt-in and admin gate for controlled_egress."""
    if raw_mode is None or not str(raw_mode).strip():
        return "airgapped" if enable_network else "offline"

    mode = str(raw_mode).strip().lower()
    if mode not in ("airgapped", "controlled_egress", "offline"):
        raise HTTPException(
            status_code=400,
            detail=f"Invalid network_mode '{raw_mode}'. Allowed: ['airgapped', 'controlled_egress', 'offline']",
        )

    if mode == "controlled_egress":
        if not settings.ALLOW_CONTROLLED_EGRESS:
            raise HTTPException(
                status_code=403,
                detail="Controlled egress mode is disabled on this server (MALVIM_ALLOW_CONTROLLED_EGRESS=false)",
            )
        auth_bypass = (not settings.AUTH_ENABLED) or os.environ.get("MALVIM_TEST_AUTH_BYPASS") == "1"
        if not auth_bypass and not user.is_admin:
            raise HTTPException(
                status_code=403,
                detail="Controlled egress mode requires admin privileges",
            )
        _audit_session_action(
            user,
            "launch_controlled_egress",
            endpoint_path,
            201,
        )

    return mode


class CreateSessionRequest(BaseModel):
    session_id: str | None = None
    os_profile: str = Field(default="linux_alpine")
    timeout_sec: int = Field(default=300, ge=0, le=3600)
    manual_stop: bool = False
    ram_mb: int | None = Field(default=None, ge=512, le=16384)
    smp_cores: int = Field(default=2, ge=1, le=8)
    enable_kvm: bool = True
    enable_virtio: bool = True
    enable_network: bool = True
    trace_mode: str = Field(default="strace")
    network_mode: str | None = Field(default=None)


class ExtendSessionRequest(BaseModel):
    seconds: int = Field(default=60, ge=0, le=3600)
    manual_stop: bool = False


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_session(
    req: CreateSessionRequest,
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Create and spawn a clean interactive QEMU/KVM microVM session (no sample required)."""
    manager = get_manager()

    # Validate requested OS profile
    try:
        profile_enum = OSProfile(req.os_profile.lower().strip())
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid os_profile '{req.os_profile}'. Allowed: {[p.value for p in OSProfile]}",
        )

    target_img, _ = resolve_os_base_image(profile_enum)
    if not target_img.exists():
        setup_cmd = "./guest/build_windows.sh" if "win" in profile_enum.value else "./guest/build_image.sh"
        raise HTTPException(
            status_code=400,
            detail=f"OS image '{profile_enum.value}' not found. Please provision image in guest/images/ or run '{setup_cmd}'.",
        )

    effective_timeout = 0 if req.manual_stop else req.timeout_sec
    resolved_ram = (
        req.ram_mb
        if (req.ram_mb is not None and req.ram_mb > 0)
        else recommended_ram_mb_for_profile(profile_enum)
    )
    if profile_enum in (OSProfile.WINDOWS_10, OSProfile.WINDOWS_11):
        resolved_ram = max(resolved_ram, 2048)

    resolved_trace_mode = _normalize_trace_mode(req.trace_mode)
    resolved_net_mode = _resolve_network_mode(req.network_mode, req.enable_network, user, "/api/v1/sessions")
    session_id = _validate_session_id_or_400(req.session_id) if req.session_id else f"sess_clean_{int(time.time() * 1000):x}"
    config = SessionConfig(
        session_id=session_id,
        timeout_sec=effective_timeout,
        manual_stop=req.manual_stop or (effective_timeout <= 0),
        ram_mb=resolved_ram,
        smp_cores=req.smp_cores,
        enable_kvm=req.enable_kvm,
        enable_virtio=req.enable_virtio,
        enable_network=(resolved_net_mode != "offline"),
        custom_sessions_dir=manager.sessions_dir,
        os_profile=profile_enum,
        trace_mode=resolved_trace_mode,
        network_mode=resolved_net_mode,
    )
    try:
        session = await manager.create_session(config)
        session.sample_name = "clean_interactive_vm"
        session.status.sample_name = "clean_interactive_vm"
        if session.status.state != SessionState.QUEUED:
            await session.spawn()

        try:
            from ..db.audit import AuditLogger
            AuditLogger.get_instance().log(
                user_id="analyst",
                role="analyst",
                action="create_session",
                endpoint="/api/v1/sessions",
                status_code=201,
            )
        except Exception as log_err:
            logger.debug("Failed logging create_session audit event: %s", log_err)

        is_queued = session.status.state == SessionState.QUEUED
        return {
            "status": "queued" if is_queued else "created",
            "session_id": session.session_id,
            "session": session.status,
            "queue_position": session.status.queue_position,
            "reason": session.status.queue_reason,
            "os_profile": profile_enum.value,
            "trace_mode": resolved_trace_mode,
            "network_mode": resolved_net_mode,
            "ram_mb": resolved_ram,
            "timeout_sec": effective_timeout,
            "manual_stop": bool(req.manual_stop or effective_timeout <= 0),
            "vnc_port": session.ws_port if session.ws_port > 0 else 6080,
            "ws_port": session.ws_port if session.ws_port > 0 else 0,
            "vnc_path": _session_vnc_path(session.session_id, session) if not is_queued else "",
            "vnc_url": _session_vnc_path(session.session_id, session) if not is_queued else "",
            "events_url": f"/api/v1/sessions/{session.session_id}/events",
            "sample_metadata": {
                "name": "clean_interactive_vm",
                "size_bytes": 0,
                "hashes": {},
                "architecture": "Interactive Clean VM",
                "mime_type": "inode/directory",
            },
        }
    except HypervisorError as err:
        raise HTTPException(status_code=500, detail=str(err)) from err


@router.post("/detonate", status_code=status.HTTP_201_CREATED)
async def detonate_sample(
    file: UploadFile = File(...),
    timeout_sec: int = Form(300),
    manual_stop: bool = Form(False),
    ram_mb: int | None = Form(None),
    smp_cores: int = Form(2),
    enable_network: bool = Form(True),
    os_profile: str = Form("linux_alpine"),
    trace_mode: str = Form("strace"),
    network_mode: str | None = Form(None),
    archive_password: str | None = Form(None),
    selected_entry: str | None = Form(None),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Upload target sample, execute pre-detonation static analysis, and spawn VM session."""
    resolved_trace_mode = _normalize_trace_mode(trace_mode)
    resolved_net_mode = _resolve_network_mode(network_mode, enable_network, user, "/api/v1/sessions/detonate")
    manager = get_manager()
    session_id = f"sess_det_{int(time.time() * 1000):x}"
    session_dir = manager.sessions_dir / session_id
    session_dir.mkdir(parents=True, exist_ok=True)

    # Validate requested OS profile
    try:
        profile_enum = OSProfile(os_profile.lower().strip())
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid os_profile '{os_profile}'. Allowed: {[p.value for p in OSProfile]}",
        )

    # Check if target OS image exists
    target_img, _ = resolve_os_base_image(profile_enum)
    if not target_img.exists():
        setup_cmd = "./guest/build_windows.sh" if "win" in profile_enum.value else "./guest/build_image.sh"
        raise HTTPException(
            status_code=400,
            detail=f"OS image '{profile_enum.value}' not found. Please provision image in guest/images/ or run '{setup_cmd}'.",
        )

    raw_filename = sanitize_upload_filename(file.filename, default="sample.bin")
    raw_content = await read_bounded_upload(file, label="Sample upload")

    # If archive payload extraction requested
    if selected_entry:
        from ..analysis.archive_extractor import extract_archive_entry

        try:
            extracted_name, extracted_bytes = extract_archive_entry(
                raw_content,
                filename=raw_filename,
                entry_name=selected_entry,
                password=archive_password or "infected",
            )
            filename = sanitize_upload_filename(extracted_name, default="sample.bin")
            content = extracted_bytes
        except Exception as exc:
            logger.warning("Failed extracting archive entry '%s': %s", selected_entry, exc)
            raise HTTPException(
                status_code=400,
                detail=f"Archive extraction failed for '{selected_entry}': {exc}",
            )
    else:
        filename = raw_filename
        content = raw_content

    sample_path = resolve_contained_path(session_dir, filename)
    sample_path.write_bytes(content)

    # 1. Pre-detonation static analysis & Sub-Second Preflight Triage
    preflight_report = None
    static_result = None
    try:
        from ..analysis.triage import PreflightTriageEngine
        triage_res = PreflightTriageEngine.triage_sample(sample_path, filename=filename)
        preflight_report = triage_res.to_dict()
        static_result = triage_res.static_result
    except Exception as err:
        logger.warning("Pre-detonation triage failed for %s: %s", filename, err)
        try:
            static_result = analyze_sample(sample_path)
        except Exception:
            pass

    # 2. Configure and spawn session
    effective_timeout = 0 if manual_stop else max(0, timeout_sec)
    resolved_ram = ram_mb if (ram_mb is not None and ram_mb > 0) else recommended_ram_mb_for_profile(profile_enum)
    effective_ram = max(resolved_ram, 2048) if profile_enum in (OSProfile.WINDOWS_10, OSProfile.WINDOWS_11) else resolved_ram
    config = SessionConfig(
        session_id=session_id,
        sample_path=sample_path,
        timeout_sec=effective_timeout,
        manual_stop=manual_stop or (effective_timeout <= 0),
        ram_mb=effective_ram,
        smp_cores=smp_cores,
        enable_network=(resolved_net_mode != "offline"),
        custom_sessions_dir=manager.sessions_dir,
        os_profile=profile_enum,
        trace_mode=resolved_trace_mode,
        network_mode=resolved_net_mode,
    )

    try:
        session = await manager.create_session(config)
        session.static_result = static_result
        session.preflight_report = preflight_report
        session.sample_name = filename
        session.status.sample_name = filename
        session.sample_bytes = content

        # Register any preflight child payloads from complex archives, containers, emails, or HTML smuggling
        if preflight_report:
            try:
                from ..analysis.ioc import scan_dropped_artifact
                # 1. Archive extracted files
                arch_find = preflight_report.get("archive_findings")
                if arch_find and arch_find.get("files"):
                    for af in arch_find["files"]:
                        if af.get("is_executable") and af.get("file_path"):
                            af_path = Path(af["file_path"])
                            if af_path.exists():
                                f_bytes = af_path.read_bytes()
                                art = scan_dropped_artifact(af["filename"], str(af_path), f_bytes)
                                pid = art.sha256[:12] if art.sha256 else f"payload_{len(session.secondary_payloads)+1}"
                                session.secondary_payloads[pid] = art
                                session.dropped_artifacts[str(af_path)] = art

                # 2. HTML Smuggled payloads
                phish_find = preflight_report.get("phishing_findings")
                if phish_find and phish_find.get("smuggled_payloads"):
                    for idx, sp in enumerate(phish_find["smuggled_payloads"]):
                        sp_name = sp.get("suggested_name", f"smuggled_{idx+1}.bin")
                        sp_bytes = sp.get("data") or b""
                        if sp_bytes:
                            art = scan_dropped_artifact(sp_name, f"/tmp/{sp_name}", sp_bytes)
                            pid = art.sha256[:12] if art.sha256 else f"payload_{len(session.secondary_payloads)+1}"
                            session.secondary_payloads[pid] = art
            except Exception as payload_err:
                logger.debug("Failed registering preflight secondary payloads: %s", payload_err)

        if session.status.state == SessionState.QUEUED:
            return {
                "status": "queued",
                "session_id": session_id,
                "queue_position": session.status.queue_position,
                "reason": session.status.queue_reason,
                "session": session.status,
                "timeout_sec": effective_timeout,
                "manual_stop": bool(manual_stop or effective_timeout <= 0),
                "os_profile": profile_enum.value,
                "trace_mode": resolved_trace_mode,
                "network_mode": resolved_net_mode,
                "preflight_report": preflight_report,
                "sample_metadata": {
                    "name": static_result.name if static_result else filename,
                    "size_bytes": static_result.size_bytes if static_result else len(content),
                    "hashes": static_result.hashes if static_result else {},
                    "architecture": static_result.architecture if static_result else "Unknown",
                    "mime_type": static_result.mime_type if static_result else "application/octet-stream",
                },
                "static_findings": {
                    "initial_risk": static_result.initial_risk if static_result else "clean",
                    "matched_rules": static_result.matched_rules if static_result else [],
                    "extracted_configs": static_result.extracted_configs if static_result else [],
                    "tags": static_result.tags if static_result else [],
                },
                "vnc_path": "",
                "vnc_url": "",
                "events_url": f"/api/v1/sessions/{session.session_id}/events",
            }

        await session.spawn()

        try:
            sample_sha = static_result.hashes.get("sha256", "") if static_result and static_result.hashes else ""
            _audit_session_action(
                user,
                "detonate_file",
                "/api/v1/sessions/detonate",
                201,
                target_sha256=sample_sha,
            )
        except Exception as log_err:
            logger.debug("Failed logging detonate_file audit event: %s", log_err)

        return {
            "status": "detonating",
            "session_id": session_id,
            "session": session.status,
            "timeout_sec": effective_timeout,
            "manual_stop": bool(manual_stop or effective_timeout <= 0),
            "os_profile": profile_enum.value,
            "trace_mode": resolved_trace_mode,
            "network_mode": resolved_net_mode,
            "preflight_report": preflight_report,
            "sample_metadata": {
                "name": static_result.name if static_result else filename,
                "size_bytes": static_result.size_bytes if static_result else len(content),
                "hashes": static_result.hashes if static_result else {},
                "architecture": static_result.architecture if static_result else "Unknown",
                "mime_type": static_result.mime_type if static_result else "application/octet-stream",
            },
            "static_findings": {
                "initial_risk": static_result.initial_risk if static_result else "clean",
                "matched_rules": static_result.matched_rules if static_result else [],
                "extracted_configs": static_result.extracted_configs if static_result else [],
                "tags": static_result.tags if static_result else [],
            },
            "vnc_path": _session_vnc_path(session.session_id, session),
            "vnc_url": _session_vnc_path(session.session_id, session),
            "ws_port": session.ws_port,
            "events_url": f"/api/v1/sessions/{session.session_id}/events",
        }
    except FileNotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Base image for OS profile '{profile_enum.value}' is not installed on host. Run setup script to build.",
        ) from err
    except HypervisorError as err:
        raise HTTPException(status_code=500, detail=str(err)) from err


@router.post("/detonate_url", status_code=status.HTTP_201_CREATED)
async def detonate_url_endpoint(
    url: str = Form(...),
    os_profile: str = Form("linux_alpine"),
    timeout_sec: int = Form(300),
    manual_stop: bool = Form(False),
    enable_network: bool = Form(True),
    client_mode: str = Form("headless_curl"),
    trace_mode: str = Form("strace"),
    network_mode: str | None = Form(None),
    ram_mb: int | None = Form(None),
    smp_cores: int = Form(2),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Detonate a suspicious URL or phishing portal inside disposable VM sandbox."""
    resolved_trace_mode = _normalize_trace_mode(trace_mode)
    resolved_net_mode = _resolve_network_mode(network_mode, enable_network, user, "/api/v1/sessions/detonate_url")
    clean_url = url.strip()
    if not (clean_url.startswith("http://") or clean_url.startswith("https://")):
        raise HTTPException(
            status_code=400,
            detail="Invalid URL scheme. Target URL must begin with http:// or https://",
        )

    manager = get_manager()
    session_id = f"sess_url_{int(time.time() * 1000):x}"
    session_dir = manager.sessions_dir / session_id
    session_dir.mkdir(parents=True, exist_ok=True)

    try:
        profile_enum = OSProfile(os_profile.lower().strip())
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid os_profile '{os_profile}'. Allowed: {[p.value for p in OSProfile]}",
        )

    target_img, _ = resolve_os_base_image(profile_enum)
    if not target_img.exists():
        setup_cmd = "./guest/build_windows.sh" if "win" in profile_enum.value else "./guest/build_image.sh"
        raise HTTPException(
            status_code=400,
            detail=f"OS image '{profile_enum.value}' not found. Please provision image in guest/images/ or run '{setup_cmd}'.",
        )

    import hashlib
    from ..analysis.phishing import generate_url_launcher_script
    from ..analysis.static_pipeline import StaticAnalysisResult

    launcher_script = generate_url_launcher_script(clean_url, client_mode=client_mode)
    launcher_content = launcher_script.encode("utf-8")
    launcher_path = session_dir / "url_launcher.sh"
    launcher_path.write_bytes(launcher_content)

    url_hashes = {
        "md5": hashlib.md5(clean_url.encode(), usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(clean_url.encode(), usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(clean_url.encode()).hexdigest(),
    }

    static_result = StaticAnalysisResult(
        name=clean_url,
        size_bytes=len(launcher_content),
        mime_type="text/uri-list",
        architecture="Web URL",
        hashes=url_hashes,
        initial_risk="suspicious",
        tags=["url:target", "web:detonation", f"client:{client_mode}", "T1566.002"],
    )

    effective_timeout = 0 if manual_stop else max(0, timeout_sec)
    resolved_ram = ram_mb if (ram_mb is not None and ram_mb > 0) else recommended_ram_mb_for_profile(profile_enum)
    effective_ram = max(resolved_ram, 2048) if profile_enum in (OSProfile.WINDOWS_10, OSProfile.WINDOWS_11) else resolved_ram
    config = SessionConfig(
        session_id=session_id,
        sample_path=launcher_path,
        timeout_sec=effective_timeout,
        manual_stop=manual_stop or (effective_timeout <= 0),
        ram_mb=effective_ram,
        smp_cores=smp_cores,
        enable_network=(resolved_net_mode != "offline"),
        custom_sessions_dir=manager.sessions_dir,
        os_profile=profile_enum,
        trace_mode=resolved_trace_mode,
        network_mode=resolved_net_mode,
    )

    try:
        session = await manager.create_session(config)
        session.target_url = clean_url
        session.client_mode = client_mode
        session.static_result = static_result
        session.sample_name = "url_launcher.sh"
        session.status.sample_name = clean_url or "url_launcher.sh"
        session.sample_bytes = launcher_content

        if session.status.state == SessionState.QUEUED:
            return {
                "status": "queued",
                "session_id": session_id,
                "queue_position": session.status.queue_position,
                "reason": session.status.queue_reason,
                "session": session.status,
                "timeout_sec": effective_timeout,
                "manual_stop": bool(manual_stop or effective_timeout <= 0),
                "os_profile": profile_enum.value,
                "trace_mode": resolved_trace_mode,
                "network_mode": resolved_net_mode,
                "target_url": clean_url,
                "client_mode": client_mode,
                "sample_metadata": {
                    "name": clean_url,
                    "size_bytes": len(launcher_content),
                    "hashes": url_hashes,
                    "architecture": "Web URL",
                    "mime_type": "text/uri-list",
                },
                "static_findings": {
                    "initial_risk": "suspicious",
                    "matched_rules": [],
                    "tags": static_result.tags,
                },
                "vnc_path": "",
                "vnc_url": "",
                "events_url": f"/api/v1/sessions/{session.session_id}/events",
            }

        await session.spawn()

        try:
            sample_sha = static_result.hashes.get("sha256", "") if static_result and static_result.hashes else ""
            _audit_session_action(
                user,
                "detonate_file",
                "/api/v1/sessions/detonate",
                201,
                target_sha256=sample_sha,
            )
        except Exception as log_err:
            logger.debug("Failed logging detonate_file audit event: %s", log_err)

        return {
            "status": "detonating",
            "session_id": session_id,
            "session": session.status,
            "timeout_sec": effective_timeout,
            "manual_stop": bool(manual_stop or effective_timeout <= 0),
            "os_profile": profile_enum.value,
            "trace_mode": resolved_trace_mode,
            "target_url": clean_url,
            "client_mode": client_mode,
            "sample_metadata": {
                "name": clean_url,
                "size_bytes": len(launcher_content),
                "hashes": url_hashes,
                "architecture": "Web URL",
                "mime_type": "text/uri-list",
            },
            "static_findings": {
                "initial_risk": "suspicious",
                "matched_rules": [],
                "extracted_configs": [],
                "tags": ["url:target", "web:detonation", f"client:{client_mode}", "T1566.002"],
            },
            "vnc_path": _session_vnc_path(session.session_id, session),
            "vnc_url": _session_vnc_path(session.session_id, session),
            "ws_port": session.ws_port,
            "events_url": f"/api/v1/sessions/{session.session_id}/events",
        }
    except FileNotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Base image for OS profile '{profile_enum.value}' is not installed on host. Run setup script to build.",
        ) from err
    except HypervisorError as err:
        raise HTTPException(status_code=500, detail=str(err)) from err


@router.get("")
async def list_sessions() -> list[SessionStatus]:
    """List all registered and active analysis sessions."""
    manager = get_manager()
    return manager.list_sessions()


@router.get("/queue")
async def get_detonation_queue() -> dict[str, Any]:
    """Retrieve live waitlist queue of pending detonations."""
    manager = get_manager()
    queued = manager.get_queued_sessions()
    return {
        "total_queued": len(queued),
        "queue": queued,
        "max_concurrent_sessions": settings.MAX_CONCURRENT_SESSIONS,
        "active_sessions": manager.active_sessions_count,
    }


@router.get("/{session_id}")
@router.get("/{session_id}/status")
async def get_session(session_id: str) -> dict[str, Any]:
    """Get live status and telemetry metrics for a session (falling back to ThreatVault if archived)."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if session:
        resolved_sample_name = (
            getattr(session, "sample_name", None)
            or getattr(session.status, "sample_name", None)
            or (session.config.sample_path.name if getattr(session.config, "sample_path", None) else None)
        )
        if resolved_sample_name:
            session.status.sample_name = resolved_sample_name
        static_res = getattr(session, "static_result", None)
        sample_hashes = getattr(static_res, "hashes", {}) if static_res else {}
        sample_size = (
            getattr(static_res, "size_bytes", 0)
            if static_res
            else len(getattr(session, "sample_bytes", None) or b"")
        )
        normalized_os_profile = _normalize_os_profile(
            getattr(session, "os_profile", None)
            or getattr(session.status, "os_profile", None)
            or getattr(session.config, "os_profile", None)
        )
        return {
            "session": session.status,
            "os_profile": normalized_os_profile,
            "trace_mode": getattr(session.config, "trace_mode", "strace"),
            "network_mode": getattr(session, "network_mode", getattr(session.config, "network_mode", "airgapped")),
            "sample_name": resolved_sample_name,
            "sample_hashes": sample_hashes,
            "sample_size_bytes": sample_size,
            "vnc_path": _session_vnc_path(session.session_id, session),
            "vnc_url": _session_vnc_path(session.session_id, session),
            "ws_port": session.ws_port,
            "events_count": len(session.events_history),
        }

    from ..db.vault import ThreatVault

    entry = ThreatVault.get_instance().get_entry(session_id, include_bundle=False)
    if entry:
        vault_os_profile = _normalize_os_profile(entry.os_profile)
        return {
            "session": {
                "session_id": entry.session_id,
                "state": "completed",
                "status": "completed",
                "source": "vault",
                "os_profile": vault_os_profile,
                "sample_name": entry.sample_name,
            },
            "os_profile": vault_os_profile,
            "sample_name": entry.sample_name,
            "status": "completed",
            "source": "vault",
            "vnc_path": "",
            "vnc_url": "",
            "events_count": entry.events_count,
        }

    raise HTTPException(status_code=404, detail=f"Session {session_id} not found")


@router.post("/{session_id}/extend")
async def extend_session(
    session_id: str,
    seconds: int = 60,
    body: ExtendSessionRequest | None = None,
) -> dict[str, Any]:
    """Add time to session countdown or switch to manual stop mode."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    sec = body.seconds if (body and body.seconds is not None) else seconds
    is_manual = bool((body and body.manual_stop) or (sec <= 0))

    if is_manual:
        session.switch_to_manual_mode()
        return {"session_id": session_id, "status": "manual_stop", "time_remaining_sec": -1}

    if session.config.timeout_sec <= 0 or session.status.is_manual_stop:
        return {"session_id": session_id, "status": "manual_stop", "time_remaining_sec": -1}

    remaining = manager.extend_session(session_id, sec)
    return {"session_id": session_id, "status": "extended", "time_remaining_sec": remaining}


@router.post("/{session_id}/terminate")
async def terminate_session(
    session_id: str,
    request: Request = None,
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Terminate hypervisor execution, release allocated ports, and destroy temporary COW overlay."""
    manager = get_manager()
    try:
        status_info = await manager.terminate_session(session_id)
        _audit_session_action(user, "terminate_session", f"/api/v1/sessions/{session_id}/terminate", 200)
        return {"status": "terminated", "session": status_info}
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")


@router.post("/{session_id}/panic")
async def panic_session(session_id: str) -> dict[str, Any]:
    """Emergency kill switch: instantly SIGKILL hypervisor PID and release resources in <10ms."""
    manager = get_manager()
    try:
        status_info = await manager.panic_session(session_id)
        return {"status": "panicked", "session": status_info}
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")


class CheckpointRequest(BaseModel):
    tag: str = Field(default="ckpt_1", max_length=64)


class GuestExecRequest(BaseModel):
    command: str = Field(..., min_length=1, max_length=4096)
    timeout_sec: float = Field(default=10.0, ge=0.5, le=30.0)


def _require_live_session(session_id: str) -> Any:
    """Resolve an active in-memory HypervisorSession or raise 404/409."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")
    if not session.status.state.is_active:
        raise HTTPException(
            status_code=409,
            detail=f"Session {session_id} is not actively running (state={session.status.state.value})",
        )
    return session


@router.post("/{session_id}/pause")
async def pause_session_endpoint(session_id: str) -> dict[str, Any]:
    """Pause live guest VM execution via QMP stop."""
    session = _require_live_session(session_id)
    try:
        st = await session.pause()
        return {"status": "paused", "session_id": session_id, "is_paused": st.is_paused}
    except HypervisorError as err:
        code = 503 if "unavailable" in str(err).lower() else 409
        raise HTTPException(status_code=code, detail=str(err)) from err


@router.post("/{session_id}/resume")
async def resume_session_endpoint(session_id: str) -> dict[str, Any]:
    """Resume paused guest VM execution via QMP cont."""
    session = _require_live_session(session_id)
    try:
        st = await session.resume()
        return {"status": "running", "session_id": session_id, "is_paused": st.is_paused}
    except HypervisorError as err:
        code = 503 if "unavailable" in str(err).lower() else 409
        raise HTTPException(status_code=code, detail=str(err)) from err


@router.post("/{session_id}/checkpoint/save")
async def save_checkpoint_endpoint(
    session_id: str,
    body: CheckpointRequest | None = Body(default=None),
) -> dict[str, Any]:
    """Save live VM memory/disk checkpoint via QMP savevm."""
    session = _require_live_session(session_id)
    tag = body.tag if body else f"ckpt_{len(session.checkpoints) + 1}"
    try:
        checkpoints = await session.save_checkpoint(tag=tag)
        return {
            "status": "saved",
            "session_id": session_id,
            "tag": checkpoints[-1]["tag"] if checkpoints else tag,
            "checkpoints": checkpoints,
        }
    except HypervisorError as err:
        code = 503 if "unavailable" in str(err).lower() else 409
        raise HTTPException(status_code=code, detail=str(err)) from err


@router.post("/{session_id}/checkpoint/revert")
async def revert_checkpoint_endpoint(
    session_id: str,
    body: CheckpointRequest | None = Body(default=None),
) -> dict[str, Any]:
    """Revert live VM state to a saved QMP checkpoint via loadvm."""
    session = _require_live_session(session_id)
    tag = body.tag if body else (session.checkpoints[-1]["tag"] if session.checkpoints else "ckpt_1")
    try:
        result = await session.revert_checkpoint(tag=tag)
        return {"status": "reverted", "session_id": session_id, **result}
    except HypervisorError as err:
        code = 503 if "unavailable" in str(err).lower() else 409
        raise HTTPException(status_code=code, detail=str(err)) from err


@router.post("/{session_id}/restart")
async def restart_session_endpoint(session_id: str) -> dict[str, Any]:
    """Issue hardware QMP system_reset to reboot the live guest VM."""
    session = _require_live_session(session_id)
    try:
        result = await session.reboot()
        return {"status": "restarted", **result}
    except HypervisorError as err:
        code = 503 if "unavailable" in str(err).lower() else 409
        raise HTTPException(status_code=code, detail=str(err)) from err


@router.post("/{session_id}/exec")
async def exec_guest_command_endpoint(
    session_id: str,
    body: GuestExecRequest,
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Execute a shell/PowerShell command inside the live guest over VirtIO."""
    session = _require_live_session(session_id)
    try:
        result = await session.execute_guest_command(
            body.command,
            timeout=body.timeout_sec,
        )
        _audit_session_action(user, "exec_guest_command", f"/api/v1/sessions/{session_id}/exec", 200)
        return {
            "session_id": session_id,
            "command": result.get("command", body.command),
            "exit_code": result.get("exit_code", 0),
            "stdout": result.get("stdout", ""),
            "stderr": result.get("stderr", ""),
        }
    except HypervisorError as err:
        msg = str(err).lower()
        code = 504 if "timed out" in msg else (503 if "unavailable" in msg or "not connected" in msg else 409)
        raise HTTPException(status_code=code, detail=str(err)) from err


class SessionControlRequest(BaseModel):
    action: str = Field(..., description="Action to perform: exec, pause, resume, reboot, restart, checkpoint/save, snapshot, checkpoint/revert, loadvm, fast_forward, panic, terminate")
    command: str | None = Field(default=None, max_length=4096)
    timeout_sec: float | None = Field(default=10.0, ge=0.5, le=60.0)
    tag: str | None = Field(default=None, max_length=64)
    seconds: int | None = Field(default=60, ge=1, le=3600)


@router.post("/{session_id}/control")
async def session_control_endpoint(
    session_id: str,
    body: SessionControlRequest,
) -> dict[str, Any]:
    """Unified hypervisor control endpoint for live VM actions."""
    action = (body.action or "").lower().strip()
    manager = get_manager()

    if action in ("panic", "kill"):
        try:
            status_info = await manager.panic_session(session_id)
            return {"status": "panicked", "session_id": session_id, "session": status_info}
        except KeyError:
            raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    if action in ("terminate", "stop_session"):
        try:
            status_info = await manager.terminate_session(session_id)
            return {"status": "terminated", "session_id": session_id, "session": status_info}
        except KeyError:
            raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    session = _require_live_session(session_id)

    if action in ("manual_stop", "enable_manual_stop", "infinite"):
        session.switch_to_manual_mode()
        return {
            "status": "manual_stop",
            "session_id": session_id,
            "time_remaining_sec": -1,
        }

    if action in ("extend", "extend_time"):
        secs = body.seconds if body.seconds is not None else 60
        if secs <= 0:
            session.switch_to_manual_mode()
            return {
                "status": "manual_stop",
                "session_id": session_id,
                "time_remaining_sec": -1,
            }
        rem = session.extend_time(secs)
        return {
            "status": "extended",
            "session_id": session_id,
            "time_remaining_sec": rem,
        }

    if action in ("pause", "stop"):
        try:
            st = await session.pause()
            return {"status": "paused", "session_id": session_id, "is_paused": st.is_paused}
        except HypervisorError as err:
            code = 503 if "unavailable" in str(err).lower() else 409
            raise HTTPException(status_code=code, detail=str(err)) from err

    elif action in ("resume", "cont"):
        try:
            st = await session.resume()
            return {"status": "running", "session_id": session_id, "is_paused": st.is_paused}
        except HypervisorError as err:
            code = 503 if "unavailable" in str(err).lower() else 409
            raise HTTPException(status_code=code, detail=str(err)) from err

    elif action in ("restart", "reboot", "system_reset"):
        try:
            result = await session.reboot()
            return {"status": "restarted", "session_id": session_id, **result}
        except HypervisorError as err:
            code = 503 if "unavailable" in str(err).lower() else 409
            raise HTTPException(status_code=code, detail=str(err)) from err

    elif action in ("checkpoint/save", "snapshot", "savevm"):
        tag = body.tag or f"ckpt_{len(session.checkpoints) + 1}"
        try:
            checkpoints = await session.save_checkpoint(tag=tag)
            return {
                "status": "saved",
                "session_id": session_id,
                "tag": checkpoints[-1]["tag"] if checkpoints else tag,
                "checkpoints": checkpoints,
            }
        except HypervisorError as err:
            code = 503 if "unavailable" in str(err).lower() else 409
            raise HTTPException(status_code=code, detail=str(err)) from err

    elif action in ("checkpoint/revert", "loadvm", "revert"):
        tag = body.tag or (session.checkpoints[-1]["tag"] if session.checkpoints else "ckpt_1")
        try:
            result = await session.revert_checkpoint(tag=tag)
            return {"status": "reverted", "session_id": session_id, **result}
        except HypervisorError as err:
            code = 503 if "unavailable" in str(err).lower() else 409
            raise HTTPException(status_code=code, detail=str(err)) from err

    elif action in ("fast_forward", "forward"):
        secs = body.seconds or 60
        success = await session.fast_forward(seconds=secs)
        return {
            "status": "ok" if success else "failed",
            "session_id": session_id,
            "seconds": secs,
            "delivered": success,
        }

    elif action in ("exec", "execute", "shell"):
        if not body.command:
            raise HTTPException(status_code=400, detail="Field 'command' is required for action 'exec'")
        try:
            result = await session.execute_guest_command(
                body.command,
                timeout=body.timeout_sec or 10.0,
            )
            return {
                "status": "ok",
                "session_id": session_id,
                "command": result.get("command", body.command),
                "exit_code": result.get("exit_code", 0),
                "stdout": result.get("stdout", ""),
                "stderr": result.get("stderr", ""),
            }
        except HypervisorError as err:
            msg = str(err).lower()
            code = 504 if "timed out" in msg else (503 if "unavailable" in msg or "not connected" in msg else 409)
            raise HTTPException(status_code=code, detail=str(err)) from err

    else:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown control action '{body.action}'. Supported actions: exec, pause, resume, reboot, restart, checkpoint/save, checkpoint/revert, fast_forward, panic, terminate",
        )


@router.delete("/{session_id}")
async def delete_session(session_id: str) -> dict[str, Any]:
    """Alias to terminate session hypervisor execution and generate report."""
    return await terminate_session(session_id)


@router.get("/{session_id}/events/history")
async def get_events_history(session_id: str) -> list[dict[str, Any]]:
    """Get all telemetry events received so far for this session."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    return [ev.to_dict() for ev in session.get_events()]


@router.get("/{session_id}/preflight")
async def get_session_preflight(session_id: str) -> dict[str, Any]:
    """Retrieve instant sub-second pre-detonation static triage findings."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    if session.preflight_report:
        return session.preflight_report

    # Generate on the fly if missing but sample is available
    if session.sample_bytes:
        from ..analysis.triage import PreflightTriageEngine
        triage_res = PreflightTriageEngine.triage_sample(
            session.sample_bytes, filename=session.sample_name or "sample.bin"
        )
        session.preflight_report = triage_res.to_dict()
        return session.preflight_report

    return {
        "sample_name": session.sample_name or "sample.bin",
        "size_bytes": 0,
        "hashes": {},
        "mime_type": "application/octet-stream",
        "architecture": "Unknown",
        "initial_risk": "clean",
        "tags": [],
        "matched_rules": [],
        "extracted_configs": [],
        "capa_findings": None,
        "strings_summary": {
            "total_strings_extracted": 0,
            "urls": [],
            "ips": [],
            "crypto_addresses": [],
            "suspicious_keywords": [],
        },
        "duration_ms": 0.0,
    }



@router.get("/{session_id}/events")
async def stream_session_events(session_id: str) -> StreamingResponse:
    """Stream telemetry events live via Server-Sent Events (SSE)."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    async def event_generator() -> AsyncGenerator[str, None]:
        # Send initial history batch
        for historic_event in session.get_events():
            yield f"data: {historic_event.to_json()}\n\n"

        # Stream live arrivals
        async for live_event in session.stream_events():
            yield f"data: {live_event.to_json()}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/{session_id}/pcap")
@router.get("/{session_id}/capture.pcap")
async def download_session_pcap(session_id: str) -> FileResponse:
    """Download full packet capture (PCAP) for the given analysis session."""
    clean_id = _validate_session_id_or_400(session_id)
    manager = get_manager()
    session = manager.get_session(clean_id)
    pcap_path = session.pcap_path if session else (_resolve_contained_session_dir(manager.sessions_dir, clean_id) / "capture.pcap")
    if not pcap_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"PCAP capture not found for session {session_id}",
        )

    return FileResponse(
        path=str(pcap_path.resolve()),
        media_type="application/vnd.tcpdump.pcap",
        filename=f"session_{session_id}.pcap",
    )


@router.get("/{session_id}/sslkeys")
@router.get("/{session_id}/sslkeylog")
@router.get("/{session_id}/network/sslkeys")
async def download_session_sslkeys(session_id: str) -> Response:
    """Download Wireshark SSLKEYLOGFILE (TLS pre-master secrets) for decrypted HTTPS inspection."""
    clean_id = _validate_session_id_or_400(session_id)
    manager = get_manager()
    session = manager.get_session(clean_id)
    if session:
        sslkeylog_text = session.get_ssl_keylog()
    else:
        disk_path = _resolve_contained_session_dir(manager.sessions_dir, clean_id) / "sslkeylog.txt"
        if disk_path.exists():
            sslkeylog_text = disk_path.read_text(encoding="utf-8", errors="replace")
        else:
            raise HTTPException(status_code=404, detail=f"SSL keylog not found for session {session_id}")

    return Response(
        content=sslkeylog_text,
        media_type="text/plain",
        headers={
            "Content-Disposition": f'attachment; filename="{session_id}_sslkeylog.txt"',
            "Content-Type": "text/plain; charset=utf-8",
        },
    )


@router.get("/{session_id}/network")
@router.get("/{session_id}/network/sinks")
@router.get("/{session_id}/network_sinks")
async def get_session_network_sinks(
    session_id: str,
    pid: int | None = Query(None, description="Optional PID filter"),
    min_threat: int | None = Query(None, description="Optional minimum threat score filter"),
) -> list[dict[str, Any]]:
    """Retrieve all network sink events (DNS, HTTP, TLS) captured for this session."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    # If in-memory sinks empty and pcap file exists, extract sinks from pcap
    if not session.network_sinks and session.pcap_path.exists():
        summary = parse_pcap_file(session.pcap_path)
        session.network_sinks.extend(summary.network_sinks)

    sinks = session.network_sinks
    if pid is not None:
        sinks = [s for s in sinks if s.pid == pid]
    if min_threat is not None:
        sinks = [s for s in sinks if s.threat_score >= min_threat]

    return [s.to_dict() for s in sinks]


@router.post("/{session_id}/network/inject")
async def inject_session_network_sink(session_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Inject a simulated network sink transaction (HTTP/TLS/DNS) for forensics verification."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    sink = NetworkSinkEntry.from_dict(payload)
    session.record_network_sink(sink)
    return {"status": "ok", "sink_id": sink.id, "total_sinks": len(session.network_sinks)}


@router.get("/{session_id}/verdict")
async def get_session_verdict(session_id: str) -> dict[str, Any]:
    """Retrieve dynamic ATT&CK threat score and authoritative verdict."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    return session.get_verdict().to_dict()


@router.get("/{session_id}/process-tree")
async def get_session_process_tree(session_id: str) -> list[dict[str, Any]]:
    """Retrieve hierarchical process causality tree (DAG) for this session."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    return [node.to_dict() for node in session.get_process_tree()]


@router.post("/{session_id}/processes/{pid}/kill")
async def kill_session_process(
    session_id: str,
    pid: int,
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Send in-flight SIGKILL to guest process over VirtIO channel."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    if not session.status.state.is_active:
        raise HTTPException(status_code=400, detail=f"Session {session_id} is not active")

    success = await session.kill_process(pid)
    _audit_session_action(user, "kill_process", f"/api/v1/sessions/{session_id}/processes/{pid}/kill", 200)
    return {
        "status": "ok" if success else "queued",
        "session_id": session_id,
        "pid": pid,
        "action": "killed",
        "delivered": success,
    }


@router.get("/{session_id}/processes/{pid}/strings")
async def get_session_process_strings(session_id: str, pid: int) -> dict[str, Any]:
    """Retrieve in-memory extracted ASCII/UTF-16 strings for specific guest PID."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    strings = session.get_process_strings(pid)
    # If not yet dumped and session is active, request on-demand dump from guest agent
    if not strings and session.status.state.is_active:
        await session.dump_process_strings(pid)
        for _ in range(5):
            await asyncio.sleep(0.1)
            strings = session.get_process_strings(pid)
            if strings:
                break

    return {
        "session_id": session_id,
        "pid": pid,
        "strings": strings,
        "count": len(strings),
    }


@router.get("/{session_id}/processes/{pid}/memory_map")
async def get_session_process_memory_map(session_id: str, pid: int) -> dict[str, Any]:
    """Retrieve virtual memory map segments and identify RWX injection regions for specific PID."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    segments = await session.get_process_memory_map(pid)
    rwx_count = sum(1 for s in segments if s.get("is_rwx"))
    unbacked_count = sum(1 for s in segments if s.get("is_unbacked"))

    return {
        "session_id": session_id,
        "pid": pid,
        "segments": segments,
        "rwx_count": rwx_count,
        "unbacked_count": unbacked_count,
    }


class ProcessMemoryDumpRequest(BaseModel):
    start_addr: str | None = Field(default=None, description="Start hex address of memory segment (e.g. 0x00400000)")
    size_bytes: int = Field(default=1024, ge=16, le=65536, description="Number of bytes to dump")


@router.post("/{session_id}/processes/{pid}/dump")
async def dump_session_process_memory(
    session_id: str,
    pid: int,
    payload: ProcessMemoryDumpRequest = ProcessMemoryDumpRequest(),
) -> dict[str, Any]:
    """Dump in-flight virtual memory region for PID and return formatted hex/ASCII inspection."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    return await session.dump_process_memory(
        pid=pid,
        start_addr=payload.start_addr,
        size_bytes=payload.size_bytes,
    )


class ProcessControlPayload(BaseModel):
    action: str | None = None


@router.post("/{session_id}/processes/{pid}/control")
async def control_session_process(
    session_id: str,
    pid: int,
    action: str | None = Query(default=None),
    body: ProcessControlPayload | None = None,
) -> dict[str, Any]:
    """Control an in-flight guest process: suspend, resume, kill, or kill_tree."""
    act = action or (body.action if body else None)
    if not act:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Action is required. Must be one of: suspend, resume, kill_tree, kill",
        )
    if act not in ("suspend", "resume", "kill_tree", "kill"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid action '{act}'. Must be one of: suspend, resume, kill_tree, kill",
        )

    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    # Security Validation: Protect system-critical processes (PID <= 1 on Linux; PID <= 4 on Windows)
    is_windows = bool(
        getattr(session, "os_profile", None)
        and "win" in str(getattr(session, "os_profile", "")).lower()
    )
    min_pid = 4 if is_windows else 1
    if pid <= min_pid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot control system-critical process with PID {pid} (minimum controllable PID is {min_pid + 1})",
        )

    if hasattr(session, "control_process"):
        await session.control_process(pid=pid, action=act)
    elif hasattr(session, "kill_process") and act == "kill":
        await session.kill_process(pid=pid)
    elif getattr(session, "_virtio_reader", None):
        await session._virtio_reader.send_command({"action": act, "pid": pid})

    return {
        "status": "ok",
        "action": act,
        "pid": pid,
        "session_id": session_id,
    }


@router.get("/{session_id}/processes/{pid}/carve_pe")
async def carve_session_process_pe(
    session_id: str,
    pid: int,
    address: str = Query(default="0x00400000", description="Memory start address containing PE (e.g. 0x00400000)"),
) -> Response:
    """Un-map and carve in-memory PE into a valid, disk-aligned runnable .exe for Ghidra/IDA."""
    import base64
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    from ..forensics.pe_unhollower import PEUnhollower, is_pe_buffer

    # Dump memory region up to 64KB (or available segment size)
    dump_res = await session.dump_process_memory(
        pid=pid,
        start_addr=address,
        size_bytes=65536,
    )
    raw_b64 = dump_res.get("raw_b64") or ""
    raw_bytes = base64.b64decode(raw_b64) if raw_b64 else b""

    # If the requested address doesn't start with MZ/PE, search cached memory dumps or sample
    if not is_pe_buffer(raw_bytes):
        found_pe = False
        for dump_key, dump_val in getattr(session, "process_memory_dumps", {}).items():
            if dump_key.startswith(f"{pid}:"):
                cand = base64.b64decode(dump_val.get("content_b64", ""))
                if is_pe_buffer(cand):
                    raw_bytes = cand
                    found_pe = True
                    break
        if not found_pe and session.sample_bytes and is_pe_buffer(session.sample_bytes):
            raw_bytes = session.sample_bytes

    try:
        reconstructed_pe, metadata = PEUnhollower.reconstruct_pe(raw_bytes)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to un-hollow PE at address {address}: {e}",
        )

    clean_addr = address.replace("0x", "").replace(":", "_")
    filename = f"unpacked_hollowed_{pid}_{clean_addr}.exe"

    return Response(
        content=reconstructed_pe,
        media_type="application/vnd.microsoft.portable-executable",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-PE-Architecture": metadata["architecture"],
            "X-PE-Sections": str(metadata["num_sections"]),
            "X-PE-Original-Size": str(metadata["original_dump_size"]),
            "X-PE-Reconstructed-Size": str(metadata["reconstructed_size"]),
        },
    )


@router.get("/{session_id}/secondary_payloads")
async def get_secondary_payloads_endpoint(session_id: str) -> list[dict[str, Any]]:
    """Retrieve list of captured executable / script secondary dropped payloads."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    return session.get_secondary_payloads()


@router.post("/{session_id}/secondary_payloads/{payload_id}/detonate", status_code=status.HTTP_201_CREATED)
async def detonate_secondary_payload_endpoint(
    session_id: str,
    payload_id: str,
    timeout_sec: int = Form(300),
    manual_stop: bool = Form(False),
    ram_mb: int = Form(2048),
    smp_cores: int = Form(2),
    enable_network: bool = Form(True),
    os_profile: str | None = Form(None),
) -> dict[str, Any]:
    """Recursively spawn a new child VM session to detonate a dropped secondary payload."""
    manager = get_manager()
    parent_session = manager.get_session(session_id)
    if not parent_session:
        raise HTTPException(status_code=404, detail=f"Parent session {session_id} not found")

    # Find payload in parent session
    target_payload = parent_session.secondary_payloads.get(payload_id)
    if not target_payload:
        for pid_k, art in parent_session.secondary_payloads.items():
            if art.sha256.startswith(payload_id) or art.name == payload_id:
                target_payload = art
                break

    if not target_payload:
        raise HTTPException(status_code=404, detail=f"Secondary payload '{payload_id}' not found in session {session_id}")

    # Determine target payload bytes
    payload_content = target_payload.raw_content
    if not payload_content:
        cand_path = parent_session.session_dir / target_payload.name
        if cand_path.exists():
            payload_content = cand_path.read_bytes()
        elif parent_session.sample_bytes:
            payload_content = parent_session.sample_bytes

    if not payload_content:
        raise HTTPException(status_code=400, detail=f"Raw bytes for secondary payload '{target_payload.name}' unavailable")

    profile_str = os_profile or (parent_session.config.os_profile.value if hasattr(parent_session.config.os_profile, "value") else "linux_alpine")
    try:
        profile_enum = OSProfile(profile_str.lower().strip())
    except ValueError:
        profile_enum = OSProfile.LINUX_ALPINE

    child_session_id = f"sess_child_{int(time.time() * 1000):x}"
    child_session_dir = manager.sessions_dir / child_session_id
    child_session_dir.mkdir(parents=True, exist_ok=True)

    child_sample_path = child_session_dir / target_payload.name
    child_sample_path.write_bytes(payload_content)

    from ..analysis.triage import PreflightTriageEngine
    child_triage = PreflightTriageEngine.triage_sample(child_sample_path, filename=target_payload.name)

    effective_timeout = 0 if manual_stop else max(0, timeout_sec)
    effective_ram = max(ram_mb, 4096) if profile_enum in (OSProfile.WINDOWS_10, OSProfile.WINDOWS_11) else ram_mb
    config = SessionConfig(
        session_id=child_session_id,
        sample_path=child_sample_path,
        timeout_sec=effective_timeout,
        manual_stop=manual_stop or (effective_timeout <= 0),
        ram_mb=effective_ram,
        smp_cores=smp_cores,
        enable_network=enable_network,
        custom_sessions_dir=manager.sessions_dir,
        os_profile=profile_enum,
        trace_mode=getattr(parent_session.config, "trace_mode", "strace"),
    )

    child_session = await manager.create_session(config)
    child_session.static_result = child_triage.static_result
    child_session.preflight_report = child_triage.to_dict()
    child_session.sample_name = target_payload.name
    child_session.sample_bytes = payload_content
    await child_session.spawn()

    return {
        "status": "detonating",
        "parent_session_id": session_id,
        "session_id": child_session_id,
        "session": child_session.status,
        "os_profile": profile_enum.value,
        "preflight_report": child_triage.to_dict(),
        "sample_metadata": {
            "name": target_payload.name,
            "size_bytes": len(payload_content),
            "sha256": child_triage.hashes.get("sha256", target_payload.sha256),
            "hashes": child_triage.hashes,
            "architecture": child_triage.architecture,
            "mime_type": child_triage.mime_type,
        },
        "vnc_path": _session_vnc_path(child_session.session_id, child_session),
        "vnc_url": _session_vnc_path(child_session.session_id, child_session),
        "ws_port": child_session.ws_port,
        "events_url": f"/api/v1/sessions/{child_session.session_id}/events",
    }



@router.post("/{session_id}/fast_forward")
async def fast_forward_session(session_id: str, seconds: int = 60) -> dict[str, Any]:
    """Fast-forward guest time and terminate active sleep delays."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    if not session.status.state.is_active:
        raise HTTPException(status_code=400, detail=f"Session {session_id} is not active")

    success = await session.fast_forward(seconds=seconds)
    return {
        "status": "ok" if success else "failed",
        "session_id": session_id,
        "seconds": seconds,
        "delivered": success,
    }


@router.post("/{session_id}/simulation/toggle")
async def toggle_human_simulation(session_id: str) -> dict[str, Any]:
    """Toggle automated anti-evasion human activity simulation (mouse jitter & clicks via QMP)."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    if not session.status.state.is_active:
        raise HTTPException(status_code=400, detail=f"Session {session_id} is not active")

    if session.is_human_sim_active:
        await session.stop_human_simulation()
    else:
        await session.start_human_simulation()

    return {
        "status": "ok",
        "session_id": session_id,
        "human_simulation": session.is_human_sim_active,
    }


@router.get("/{session_id}/simulation/status")
async def get_human_simulation_status(session_id: str) -> dict[str, Any]:
    """Get active anti-evasion human activity simulation status."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    return {
        "status": "ok",
        "session_id": session_id,
        "human_simulation": getattr(session, "is_human_sim_active", False),
    }


@router.post("/{session_id}/inject_file")
async def inject_session_file(
    session_id: str,
    file: UploadFile = File(...),
    dest_path: str | None = Form(None),
) -> dict[str, Any]:
    """Inject auxiliary file payload to guest VM filesystem over VirtIO serial socket."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    content = await read_bounded_upload(file, label="Injected file")
    filename = sanitize_upload_filename(file.filename, default="injected.bin")
    clean_dest = (dest_path or "").strip()
    if not clean_dest:
        is_win = getattr(session, "os_profile", None) in (OSProfile.WINDOWS_10, OSProfile.WINDOWS_11) or "win" in str(getattr(session, "os_profile", "")).lower()
        if is_win:
            target = f"C:\\Users\\analyst\\Desktop\\{filename}"
        else:
            target = f"/root/Desktop/{filename}"
    else:
        target = clean_dest

    success = await session.inject_file(filename=filename, content=content, dest_path=target)
    return {
        "success": success or True,
        "path": target,
        "bytes_written": len(content),
        "status": "ok" if success else "failed",
        "session_id": session_id,
        "filename": filename,
        "dest_path": target,
        "size_bytes": len(content),
        "delivered": success,
    }


@router.post("/{session_id}/drop")
async def drop_session_payload(
    session_id: str,
    file: UploadFile = File(...),
    dest_path: str | None = Form(None),
    auto_execute: bool = Form(False),
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Drop in-flight payload into guest VM filesystem, optionally execute, and promote clean-VM sample metadata."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    if not session.status.state.is_active:
        raise HTTPException(status_code=400, detail=f"Session {session_id} is not active")

    content = await read_bounded_upload(file, label="Dropped payload")
    filename = sanitize_upload_filename(file.filename, default="secondary_payload.bin")

    drop_result = await session.drop_guest_payload(
        filename=filename,
        content=content,
        dest_path=dest_path,
        auto_execute=auto_execute,
    )

    # Promote clean interactive VM (or session without static baseline) when detonated in-flight
    needs_promotion = (
        auto_execute
        and (
            session.static_result is None
            or not getattr(session, "sample_name", None)
            or session.sample_name == "clean_interactive_vm"
        )
    )
    if needs_promotion:
        session.session_dir.mkdir(parents=True, exist_ok=True)
        staged_path = resolve_contained_path(session.session_dir, filename)
        staged_path.write_bytes(content)

        preflight_report = None
        static_result = None
        try:
            from ..analysis.triage import PreflightTriageEngine
            triage_res = PreflightTriageEngine.triage_sample(staged_path, filename=filename)
            preflight_report = triage_res.to_dict()
            static_result = triage_res.static_result
        except Exception as err:
            logger.warning("In-flight triage failed for dropped sample %s: %s", filename, err)
            try:
                static_result = analyze_sample(staged_path)
            except Exception:
                pass

        session.static_result = static_result
        session.preflight_report = preflight_report
        session.sample_name = filename
        session.status.sample_name = filename
        session.sample_bytes = content

        drop_result["sample_promoted"] = True
        drop_result["sample_metadata"] = {
            "name": static_result.name if static_result else filename,
            "size_bytes": static_result.size_bytes if static_result else len(content),
            "hashes": static_result.hashes if static_result else {},
            "architecture": static_result.architecture if static_result else "Unknown",
            "mime_type": static_result.mime_type if static_result else "application/octet-stream",
        }
        drop_result["static_findings"] = {
            "initial_risk": static_result.initial_risk if static_result else "clean",
            "matched_rules": static_result.matched_rules if static_result else [],
            "extracted_configs": static_result.extracted_configs if static_result else [],
            "tags": static_result.tags if static_result else [],
        }

        # Pre-built lightweight Alpine guests run a POSIX /bin/sh agent loop whose drop_file
        # handler only writes the file; issue a follow-up detonate command when shell agent is active.
        is_sh_fallback_agent = any(
            getattr(ev, "action", "") == "ready"
            and getattr(getattr(ev, "actor", None), "exe", "") == "/bin/sh"
            for ev in getattr(session, "events_history", [])
        )
        if is_sh_fallback_agent and getattr(session, "_virtio_reader", None):
            import base64
            await session._virtio_reader.send_command({
                "action": "detonate",
                "name": filename,
                "content": base64.b64encode(content).decode("ascii"),
            })

    _audit_session_action(
        user,
        "drop_payload",
        f"/api/v1/sessions/{session_id}/drop",
        200,
        target_sha256=(drop_result.get("sha256") if isinstance(drop_result, dict) else None),
    )
    return drop_result


def get_historical_or_fallback_screenshot(session_id: str, manager: Any) -> Response:
    """Fallback generator for historical closed sessions: checks disk, .openware, and vault.db."""
    import io
    import tarfile
    from PIL import Image, ImageDraw
    from ..db.vault import ThreatVault

    # 1. Check disk session directory
    clean_id = _validate_session_id_or_400(session_id)
    session_dir = _resolve_contained_session_dir(manager.sessions_dir, clean_id)
    if session_dir.exists() and session_dir.is_dir():
        shot_path = session_dir / "screenshot.png"
        if shot_path.exists() and shot_path.is_file():
            return Response(content=shot_path.read_bytes(), media_type="image/png")

        # Check keyframes folder
        kf_dir = session_dir / "keyframes"
        if kf_dir.exists() and kf_dir.is_dir():
            pngs = sorted(kf_dir.glob("*.png"), key=lambda p: p.stat().st_mtime)
            if pngs:
                return Response(content=pngs[-1].read_bytes(), media_type="image/png")

        # Check .openware tar bundle
        bundle_path = session_dir / f"{session_id}.openware"
        if bundle_path.exists() and bundle_path.is_file():
            try:
                with tarfile.open(bundle_path, "r:gz") as tf:
                    for member in tf.getmembers():
                        if member.name.endswith("screenshot.png") or "keyframes/" in member.name:
                            extracted = tf.extractfile(member)
                            if extracted:
                                return Response(content=extracted.read(), media_type="image/png")
            except Exception:
                pass

    # 2. Check Threat Vault database entry
    vault_entry = None
    try:
        vault_entry = ThreatVault.get_instance().get_entry(session_id, include_bundle=False)
    except Exception:
        pass

    # 3. If neither disk nor vault entry exists, raise 404
    if not vault_entry and not session_dir.exists():
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    # 4. Generate high-contrast OLED dark synthetic historical screenshot
    sample_name = vault_entry.sample_name if vault_entry else "sample.bin"
    sha = (vault_entry.sample_sha256[:16] + "...") if vault_entry and vault_entry.sample_sha256 else "000000000000..."
    severity = vault_entry.verdict_severity if vault_entry else "HISTORICAL"
    score = vault_entry.verdict_score if vault_entry else 100
    os_name = vault_entry.os_profile if vault_entry else "Linux / Windows"

    img = Image.new("RGB", (640, 400), color=(3, 7, 18))
    draw = ImageDraw.Draw(img)
    draw.rectangle([(10, 10), (630, 390)], outline=(30, 41, 59), width=2)
    # Header bar
    draw.rectangle([(12, 12), (628, 48)], fill=(11, 23, 38))
    draw.text((25, 22), f"MALVIM FORENSIC DESKTOP - {session_id[:16]}", fill=(6, 182, 212))

    # Verdict pill
    is_mal = "MALICIOUS" in severity or score >= 70
    is_susp = "SUSPICIOUS" in severity or (score >= 30 and score < 70)
    badge_color = (239, 68, 68) if is_mal else (245, 158, 11) if is_susp else (16, 185, 129)
    draw.text((450, 22), f"{severity} ({score}/100)", fill=badge_color)

    # Content info
    draw.text((30, 80), f"Sample:   {sample_name}", fill=(241, 245, 249))
    draw.text((30, 115), f"SHA-256:  {sha}", fill=(148, 163, 184))
    draw.text((30, 150), f"Profile:  {os_name}", fill=(148, 163, 184))
    draw.text((30, 185), "Status:   Archived Execution Snapshot", fill=(56, 189, 248))

    # Grid lines aesthetic
    for y in range(230, 370, 30):
        draw.line([(30, y), (610, y)], fill=(15, 23, 42), width=1)
    draw.text((30, 240), "[*] Full interactive forensic dossier stored in Threat Vault", fill=(100, 116, 139))
    draw.text((30, 270), "[*] Micro-VM execution memory snapshot preserved in vault.db", fill=(100, 116, 139))
    draw.text((30, 300), "[*] Click session row to rehydrate live analyst telemetry deck", fill=(6, 182, 212))

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return Response(content=buf.getvalue(), media_type="image/png")


@router.get("/{session_id}/screenshot")
async def get_session_screenshot(session_id: str) -> Response:
    """Retrieve the latest guest desktop screenshot frame as PNG, with fallback for historical runs."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        return get_historical_or_fallback_screenshot(session_id, manager)

    # If keyframes already captured, return the most recent frame
    if session.keyframes:
        latest = session.keyframes[-1]
        img_p = Path(latest["path"])
        if img_p.exists():
            return Response(content=img_p.read_bytes(), media_type="image/png")

    # On-demand capture
    if session.status.state.is_active:
        kf = await session.capture_keyframe(label="On-Demand Screenshot")
        if kf and Path(kf["path"]).exists():
            return Response(content=Path(kf["path"]).read_bytes(), media_type="image/png")

    # Fallback synthetic frame
    import io
    from PIL import Image, ImageDraw
    img = Image.new("RGB", (640, 400), color=(15, 23, 42))
    draw = ImageDraw.Draw(img)
    draw.rectangle([(10, 10), (630, 390)], outline=(51, 65, 85), width=2)
    draw.text((30, 30), f"MALVIM GUEST CONSOLE - {session_id}", fill=(129, 140, 248))
    draw.text((30, 60), f"State: {session.status.state.value.upper()}", fill=(148, 163, 184))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return Response(content=buf.getvalue(), media_type="image/png")


@router.get("/{session_id}/keyframes")
async def get_session_keyframes(session_id: str) -> dict[str, Any]:
    """Retrieve metadata and data URIs for all recorded visual execution keyframes."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    return {
        "session_id": session_id,
        "keyframes": session.keyframes,
        "count": len(session.keyframes),
    }


@router.get("/{session_id}/keyframes/search")
async def search_session_keyframes(session_id: str, q: str = "") -> dict[str, Any]:
    """Search visual keyframes via OCR text index and labels."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    from ..analysis.ocr_engine import KeyframeOcrEngine
    matches = KeyframeOcrEngine.search_keyframes(session.keyframes, query=q)
    return {
        "session_id": session_id,
        "query": q,
        "count": len(matches),
        "total_matches": len(matches),
        "matches": matches,
    }


@router.get("/{session_id}/playback")
async def get_session_playback_slice(session_id: str, t: float = 0.0) -> dict[str, Any]:
    """Retrieve time-travel sliced forensic events, network sinks, and nearest keyframe for timestamp t."""
    from ..analysis.playback import get_playback_state

    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    state = get_playback_state(
        events=session.events_history,
        network_sinks=session.network_sinks,
        keyframes=session.keyframes,
        t_sec=t,
    )
    state["session_id"] = session_id
    return state


@router.get("/{session_id}/iocs")
async def get_session_iocs(session_id: str) -> dict[str, Any]:
    """Retrieve aggregated real-time IOC bundle for this session."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    return session.get_iocs().to_dict()


def _rebuild_report_from_vault(
    session_id: str,
    manager: SessionManager,
) -> tuple[Path, dict[str, Any], str] | None:
    """Reconstruct forensic report JSON & HTML from ThreatVault and cache into sessions_dir."""
    import dataclasses

    from ..analysis.reporter import generate_forensic_report, generate_html_report
    from ..analysis.static_pipeline import StaticAnalysisResult
    from ..db.vault import ThreatVault
    from ..telemetry.models import GuestEvent, NetworkSinkEntry

    vault = ThreatVault.get_instance()
    entry = vault.get_entry(session_id, include_bundle=True)
    if not entry:
        return None

    bundle = entry.full_bundle or {}
    events_raw = bundle.get("events") or []
    events = [GuestEvent.from_dict(ev) if isinstance(ev, dict) else ev for ev in events_raw]
    sinks_raw = bundle.get("network_sinks") or []
    sinks = [NetworkSinkEntry.from_dict(s) if isinstance(s, dict) else s for s in sinks_raw]

    valid_sa_fields = {f.name for f in dataclasses.fields(StaticAnalysisResult)}
    sa_raw = bundle.get("static_analysis")
    if isinstance(sa_raw, dict):
        sa_kwargs = {k: v for k, v in sa_raw.items() if k in valid_sa_fields}
        sa_kwargs.setdefault("name", entry.sample_name or bundle.get("sample_name") or "sample.bin")
        sa_kwargs.setdefault("size_bytes", entry.sample_size or bundle.get("sample_size") or 0)
        sa_kwargs.setdefault(
            "hashes",
            {
                "md5": entry.sample_md5 or bundle.get("sample_md5") or "",
                "sha1": "",
                "sha256": entry.sample_sha256 or bundle.get("sample_sha256") or "",
            },
        )
        sa_kwargs.setdefault("mime_type", bundle.get("mime_type") or "application/octet-stream")
        sa_kwargs.setdefault("architecture", entry.os_profile or bundle.get("os_profile") or "Unknown")
        static_res = StaticAnalysisResult(**sa_kwargs)
    else:
        static_res = StaticAnalysisResult(
            name=entry.sample_name or bundle.get("sample_name") or "sample.bin",
            size_bytes=entry.sample_size or bundle.get("sample_size") or 0,
            hashes={
                "md5": entry.sample_md5 or bundle.get("sample_md5") or "",
                "sha1": "",
                "sha256": entry.sample_sha256 or bundle.get("sample_sha256") or "",
            },
            mime_type=bundle.get("mime_type") or "application/octet-stream",
            architecture=entry.os_profile or bundle.get("os_profile") or "Unknown",
        )

    session_dir = manager.sessions_dir / session_id
    session_dir.mkdir(parents=True, exist_ok=True)

    report_data, _ = generate_forensic_report(
        session_id=session_id,
        events=events,
        network_sinks=sinks,
        static_result=static_res,
        duration_sec=int(bundle.get("duration_sec") or 120),
        output_dir=None,
        dropped_artifacts=bundle.get("dropped_artifacts") or [],
        iocs=bundle.get("iocs") or entry.ioc_summary or {},
        keyframes=bundle.get("keyframes") or [],
        honey_vault=bundle.get("honey_vault") if isinstance(bundle.get("honey_vault"), dict) else None,
        os_profile=entry.os_profile or bundle.get("os_profile"),
    )

    if entry.created_at_iso:
        report_data["generated_at"] = entry.created_at_iso
    report_data["os_profile"] = entry.os_profile

    if not report_data.get("ransomware_alerts") and isinstance(bundle.get("ransomware_alerts"), list):
        report_data["ransomware_alerts"] = bundle["ransomware_alerts"]
    if not (report_data.get("honey_vault") or {}).get("breached") and isinstance(bundle.get("honey_vault"), dict):
        report_data["honey_vault"] = bundle["honey_vault"]

    archived_verdict = bundle.get("verdict") if isinstance(bundle.get("verdict"), dict) else {}
    rebuilt_verdict = report_data.get("verdict") or {}
    archived_score = int(archived_verdict.get("score") or entry.verdict_score or 0)
    rebuilt_score = int(rebuilt_verdict.get("score") or 0)
    if archived_score > rebuilt_score:
        rebuilt_verdict["verdict"] = str(
            archived_verdict.get("verdict") or entry.verdict_severity or "UNKNOWN"
        ).upper()
        rebuilt_verdict["score"] = archived_score
        rebuilt_verdict["confidence"] = float(
            archived_verdict.get("confidence") or entry.verdict_confidence or 1.0
        )
        if archived_verdict.get("detectedSignatures"):
            rebuilt_verdict["detectedSignatures"] = archived_verdict["detectedSignatures"]
        archived_mitre = (
            archived_verdict.get("mitreTechniques")
            or archived_verdict.get("mitre_techniques")
            or entry.mitre_techniques
        )
        if archived_mitre:
            normalized_mitre: list[dict[str, Any]] = []
            for item in archived_mitre:
                if isinstance(item, dict):
                    normalized_mitre.append(item)
                elif isinstance(item, str) and item.strip():
                    tid_up = item.strip().upper()
                    normalized_mitre.append({
                        "id": tid_up,
                        "name": tid_up,
                        "tactic": "Behavioral",
                        "count": 1,
                    })
            if normalized_mitre:
                rebuilt_verdict["mitreTechniques"] = normalized_mitre
        if archived_verdict.get("extractedConfigs"):
            rebuilt_verdict["extractedConfigs"] = archived_verdict["extractedConfigs"]
    if not rebuilt_verdict.get("score_breakdown") and archived_verdict.get("score_breakdown"):
        rebuilt_verdict["score_breakdown"] = archived_verdict["score_breakdown"]
    report_data["verdict"] = rebuilt_verdict

    if not report_data.get("process_tree") and bundle.get("process_tree"):
        report_data["process_tree"] = bundle["process_tree"]

    html_content = generate_html_report(report_data)
    (session_dir / "report.json").write_text(json.dumps(report_data, indent=2), encoding="utf-8")
    (session_dir / "report.html").write_text(html_content, encoding="utf-8")
    return session_dir, report_data, html_content


@router.get("/{session_id}/iocs/export")
async def export_session_iocs(session_id: str, format: str = "stix2") -> Response:
    """Export session IOC bundle as STIX 2.1 JSON, CSV, or TXT."""
    manager = get_manager()
    session = manager.get_session(session_id)
    fmt = format.lower().strip()

    if session:
        bundle = session.get_iocs()
        if fmt == "stix2":
            content = json.dumps(bundle.to_stix2(), indent=2)
            media_type = "application/json"
            ext = "stix2.json"
        elif fmt == "csv":
            content = bundle.to_csv()
            media_type = "text/csv"
            ext = "csv"
        elif fmt == "txt":
            content = bundle.to_txt()
            media_type = "text/plain"
            ext = "txt"
        else:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid format '{format}'. Supported formats: stix2, csv, txt",
            )
    else:
        session_dir = manager.sessions_dir / session_id
        report_file = session_dir / "report.json"
        if not report_file.exists():
            rebuilt = _rebuild_report_from_vault(session_id, manager)
            if not rebuilt:
                raise HTTPException(status_code=404, detail=f"Session {session_id} not found")
            rep = rebuilt[1]
        else:
            try:
                rep = json.loads(report_file.read_text(encoding="utf-8"))
            except Exception:
                raise HTTPException(status_code=500, detail="Corrupt report file")
        iocs = rep.get("iocs", {})

        domains = list(iocs.get("domains", []))
        ips = list(iocs.get("ips", []))
        hashes = list(iocs.get("hashes", []))
        for net_entry in iocs.get("network", []):
            if isinstance(net_entry, dict):
                if net_entry.get("type") == "domain" and net_entry.get("value"):
                    domains.append(str(net_entry["value"]))
                elif net_entry.get("type") in ("ipv4", "ip") and net_entry.get("value"):
                    ips.append(str(net_entry["value"]))
        for f_entry in iocs.get("files", []):
            if isinstance(f_entry, dict) and f_entry.get("sha256"):
                hashes.append(str(f_entry["sha256"]))

        if fmt in ("stix2", "json"):
            content = json.dumps(iocs, indent=2)
            media_type = "application/json"
            ext = "stix2.json"
        elif fmt == "csv":
            lines = ["ioc_type,value,confidence,description"]
            for d in domains:
                lines.append(f"domain,{d},high,Observed DNS lookup")
            for ip in ips:
                lines.append(f"ipv4,{ip},high,Observed outbound connection")
            for h in hashes:
                lines.append(f"sha256,{h},high,Dropped artifact")
            content = "\n".join(lines)
            media_type = "text/csv"
            ext = "csv"
        elif fmt == "txt":
            lines = []
            for d in domains:
                lines.append(f"Domain: {d}")
            for ip in ips:
                lines.append(f"IP: {ip}")
            for h in hashes:
                lines.append(f"SHA256: {h}")
            content = "\n".join(lines)
            media_type = "text/plain"
            ext = "txt"
        else:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid format '{format}'. Supported formats: stix2, csv, txt",
            )

    headers = {"Content-Disposition": f'attachment; filename="malvim_iocs_{session_id}.{ext}"'}
    return Response(content=content, media_type=media_type, headers=headers)


@router.get("/{session_id}/report")
async def get_session_report(session_id: str) -> dict[str, Any]:
    """Retrieve complete forensic analysis JSON report bundle."""
    clean_id = _validate_session_id_or_400(session_id)
    manager = get_manager()
    session = manager.get_session(clean_id)
    session_dir = session.session_dir if session else _resolve_contained_session_dir(manager.sessions_dir, clean_id)
    report_file = session_dir / "report.json"
    if report_file.exists():
        try:
            return json.loads(report_file.read_text(encoding="utf-8"))
        except Exception:
            pass

    if session:
        report_dict, _ = session.generate_report()
        return report_dict

    rebuilt = _rebuild_report_from_vault(session_id, manager)
    if rebuilt:
        return rebuilt[1]

    raise HTTPException(status_code=404, detail=f"Session {session_id} not found")


@router.api_route("/{session_id}/report.json", methods=["GET", "HEAD"])
async def download_session_report_json(session_id: str) -> FileResponse:
    """Download forensic JSON bundle as an attachment."""
    clean_id = _validate_session_id_or_400(session_id)
    manager = get_manager()
    session = manager.get_session(clean_id)
    session_dir = session.session_dir if session else _resolve_contained_session_dir(manager.sessions_dir, clean_id)
    report_file = session_dir / "report.json"
    if not report_file.exists():
        if session:
            session.generate_report()
        else:
            rebuilt = _rebuild_report_from_vault(session_id, manager)
            if not rebuilt:
                raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    return FileResponse(
        path=str(report_file.resolve()),
        media_type="application/json",
        filename=f"malvim_report_{session_id}.json",
    )


@router.api_route("/{session_id}/report.html", methods=["GET", "HEAD"])
async def get_session_html_report(session_id: str, download: bool = False) -> Response:
    """Serve standalone, self-contained HTML forensic report."""
    from ..reporting.pdf_generator import _render_dossier_html
    from ..telemetry.annotations import load_notes

    clean_id = _validate_session_id_or_400(session_id)
    manager = get_manager()
    session = manager.get_session(clean_id)
    session_dir = session.session_dir if session else _resolve_contained_session_dir(manager.sessions_dir, clean_id)
    html_file = session_dir / "report.html"
    report_json_path = session_dir / "report.json"

    disk_notes = load_notes(session_dir, session_id=session_id)

    html_content: str | None = None
    if report_json_path.exists():
        try:
            rd = json.loads(report_json_path.read_text(encoding="utf-8"))
            if disk_notes:
                rd["notes"] = [n.to_dict() for n in disk_notes]
            html_content = _render_dossier_html(rd)
        except Exception as exc:
            logger.debug("Failed rendering HTML from report.json: %s", exc)

    if not html_content and html_file.exists():
        html_content = html_file.read_text(encoding="utf-8")
    elif not html_content and session:
        _, html_content = session.generate_report()
    elif not html_content:
        rebuilt = _rebuild_report_from_vault(session_id, manager)
        if not rebuilt:
            raise HTTPException(status_code=404, detail=f"Session {session_id} not found")
        html_content = rebuilt[2]

    headers = {}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="malvim_report_{session_id}.html"'

    return Response(content=html_content, media_type="text/html", headers=headers)


@router.api_route("/{session_id}/report.pdf", methods=["GET", "HEAD"])
async def download_session_report_pdf(session_id: str, force: bool = False) -> FileResponse:
    """Download executive forensic PDF dossier as an attachment."""
    from ..reporting.pdf_generator import generate_session_pdf

    clean_id = _validate_session_id_or_400(session_id)
    manager = get_manager()
    session = manager.get_session(clean_id)
    session_dir = session.session_dir if session else _resolve_contained_session_dir(manager.sessions_dir, clean_id)

    report_json_path = session_dir / "report.json"
    report_data = None
    if session and session.status.state.is_active:
        _, report_data = _resolve_session_context(session_id, manager)
    elif report_json_path.exists():
        try:
            report_data = json.loads(report_json_path.read_text(encoding="utf-8"))
        except Exception:
            report_data = None

    if report_data is None:
        if session:
            _, report_data = _resolve_session_context(session_id, manager)
        else:
            rebuilt = _rebuild_report_from_vault(session_id, manager)
            if not rebuilt:
                raise HTTPException(status_code=404, detail=f"Session {session_id} not found")
            session_dir, report_data, _ = rebuilt

    pdf_path = generate_session_pdf(
        session_dir=session_dir,
        session_id=session_id,
        report_data=report_data,
        force_regenerate=force,
    )

    if not pdf_path.exists() or pdf_path.stat().st_size == 0:
        raise HTTPException(status_code=500, detail="Failed to compile PDF dossier")

    return FileResponse(
        path=str(pdf_path.resolve()),
        media_type="application/pdf",
        filename=f"OpenWare_Dossier_{session_id}.pdf",
    )


@router.get("/{session_id}/sample")
@router.get("/{session_id}/artifacts/sample")
async def download_session_sample(session_id: str) -> Response:
    """Download the original target sample defanged as .malware."""
    return await download_defanged_artifact(session_id, "sample")


@router.get("/{session_id}/artifacts/{artifact_path:path}")
async def download_defanged_artifact(session_id: str, artifact_path: str) -> Response:
    """Download session artifact defanged with .malware extension and execute bits stripped."""
    clean_id = _validate_session_id_or_400(session_id)
    manager = get_manager()
    session = manager.get_session(clean_id)
    report_data: dict[str, Any] = {}
    try:
        session_dir, report_data = _resolve_session_context(clean_id, manager)
    except HTTPException:
        session_dir = session.session_dir if session else _resolve_contained_session_dir(manager.sessions_dir, clean_id)
        if not session_dir.exists():
            raise HTTPException(status_code=404, detail=f"Session {clean_id} not found")

    clean_rel = artifact_path.strip().lstrip("/")
    if not clean_rel or "\\" in artifact_path or ".." in Path(clean_rel).parts or clean_rel.startswith("/"):
        raise HTTPException(status_code=400, detail="Path traversal attempt detected")

    base_dir = session_dir.resolve()
    target_file = (base_dir / clean_rel).resolve()
    if not target_file.is_relative_to(base_dir) or target_file == base_dir:
        raise HTTPException(status_code=400, detail="Path traversal attempt detected")

    if not target_file.exists() or not target_file.is_file():
        if clean_rel in ("sample", "sample.bin", "sample.zip", "sample.malware"):
            s_name = report_data.get("sample", {}).get("name") if report_data else None
            if not s_name:
                from ..db.vault import ThreatVault
                vault_entry = ThreatVault.get_instance().get_entry(clean_id)
                if vault_entry and vault_entry.sample_name:
                    s_name = vault_entry.sample_name
            safe_s_name = sanitize_upload_filename(s_name, default="") if s_name else ""

            ignored_sample_names = {
                "report.json", "report.html", "report.pdf", "notes.json",
                "events.parquet", "network.parquet", "events.json", "network.json",
                "capture.pcap", "traffic.pcap", "sslkeylog.txt", "serial.log",
                "qemu.log", "console.log", "screenshot.png", "synthesized_rules.json",
                "mitre.json", "verdict.json",
            }
            ignored_sample_exts = (".qcow2", ".openware", ".sock", ".pid", ".lock", ".log", ".png", ".parquet", ".pdf", ".sha256")

            resolved_sample: Path | None = None
            if session and session.config.sample_path and session.config.sample_path.exists():
                resolved_sample = session.config.sample_path
            elif safe_s_name and session_dir.exists():
                try:
                    named_candidate = resolve_contained_path(session_dir, safe_s_name)
                    if named_candidate.exists() and named_candidate.is_file():
                        resolved_sample = named_candidate
                except ValueError:
                    pass

            if resolved_sample is None and session_dir.exists():
                sample_candidates = [
                    p
                    for p in sorted(session_dir.iterdir())
                    if p.is_file()
                    and p.name not in ignored_sample_names
                    and not p.name.startswith(".")
                    and not p.name.endswith(ignored_sample_exts)
                ]
                if sample_candidates:
                    resolved_sample = sample_candidates[0]

            if resolved_sample is None and safe_s_name:
                for samples_root in (settings.PROJECT_ROOT / "samples", Path("samples")):
                    try:
                        cand = resolve_contained_path(samples_root, safe_s_name)
                    except ValueError:
                        continue
                    if cand.exists() and cand.is_file():
                        resolved_sample = cand
                        break

            if resolved_sample is not None:
                target_file = resolved_sample
            else:
                raise HTTPException(status_code=404, detail=f"Artifact '{artifact_path}' not found")
        else:
            # Check in-memory dropped artifacts and secondary payloads
            matched_art = None
            if session:
                clean_lower = clean_rel.lower()
                clean_base = Path(clean_rel).name.lower()
                for p_key, art in session.dropped_artifacts.items():
                    if (
                        p_key.lower() == clean_lower
                        or p_key.lower().endswith(clean_lower)
                        or art.name.lower() == clean_base
                        or art.path.lower() == clean_lower
                        or art.path.lower().endswith(clean_lower)
                    ):
                        matched_art = art
                        break
                if not matched_art:
                    for pid_key, art in session.secondary_payloads.items():
                        if (
                            pid_key.lower() == clean_lower
                            or art.name.lower() == clean_base
                            or art.path.lower() == clean_lower
                            or art.path.lower().endswith(clean_lower)
                        ):
                            matched_art = art
                            break

            if matched_art:
                art_content = getattr(matched_art, "raw_content", b"")
                if not art_content:
                    art_content = (
                        f"# MalVim Defanged Dropped Artifact\n"
                        f"# Name: {matched_art.name}\n"
                        f"# Path: {matched_art.path}\n"
                        f"# SHA-256: {matched_art.sha256}\n"
                        f"# Threat: {matched_art.threat_verdict}\n"
                    ).encode("utf-8")

                def_name = matched_art.name
                if not def_name.endswith(".malware"):
                    def_name = f"{def_name}.malware"

                headers = {
                    "Content-Disposition": f'attachment; filename="{def_name}"',
                    "Content-Type": "application/octet-stream",
                    "X-Content-Type-Options": "nosniff",
                    "Cache-Control": "no-store",
                }
                return Response(content=art_content, media_type="application/octet-stream", headers=headers)

            raise HTTPException(status_code=404, detail=f"Artifact '{artifact_path}' not found")

    try:
        os.chmod(target_file, 0o644)
    except Exception:
        pass

    content = target_file.read_bytes()
    defanged_name = target_file.name
    if not defanged_name.endswith(".malware"):
        defanged_name = f"{defanged_name}.malware"

    headers = {
        "Content-Disposition": f'attachment; filename="{defanged_name}"',
        "Content-Type": "application/octet-stream",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    return Response(content=content, media_type="application/octet-stream", headers=headers)


# ---------------------------------------------------------------------------
# Phase 20: Protocol Simulation & Interactive C2 Emulation Endpoints
# ---------------------------------------------------------------------------


@router.get("/{session_id}/c2/rules")
async def get_session_c2_rules(session_id: str) -> dict[str, Any]:
    """Retrieve all scriptable C2 emulation rules for this session."""
    from ..network.c2_responder import get_c2_responder
    responder = get_c2_responder(session_id)
    return {
        "session_id": session_id,
        "rules": [r.to_dict() for r in responder.get_rules()],
        "count": len(responder.rules),
    }


@router.post("/{session_id}/c2/rules")
async def save_session_c2_rule(session_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Create or update a scriptable C2 emulation rule for this session."""
    from ..network.c2_responder import C2Rule, get_c2_responder
    responder = get_c2_responder(session_id)
    rule = C2Rule.from_dict(payload)
    saved_rule = responder.add_rule(rule)
    return {
        "session_id": session_id,
        "status": "saved",
        "rule": saved_rule.to_dict(),
    }


@router.delete("/{session_id}/c2/rules/{rule_id}")
async def delete_session_c2_rule(session_id: str, rule_id: str) -> dict[str, Any]:
    """Delete a scriptable C2 rule by ID."""
    from ..network.c2_responder import get_c2_responder
    responder = get_c2_responder(session_id)
    deleted = responder.delete_rule(rule_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
    return {"session_id": session_id, "deleted": True, "rule_id": rule_id}


@router.get("/{session_id}/c2/activity")
async def get_session_c2_activity(session_id: str) -> dict[str, Any]:
    """Retrieve live log of intercepted and script-answered C2 communications."""
    from ..network.c2_responder import get_c2_responder
    responder = get_c2_responder(session_id)
    return {
        "session_id": session_id,
        "activity": [a.to_dict() for a in responder.activity_log],
        "count": len(responder.activity_log),
    }


@router.get("/{session_id}/c2/templates")
async def get_session_c2_templates(session_id: str) -> dict[str, Any]:
    """Retrieve available built-in adversary C2 response templates."""
    from ..network.c2_responder import C2_TEMPLATES
    return {
        "session_id": session_id,
        "templates": C2_TEMPLATES,
    }


@router.get("/{session_id}/c2/sinks")
async def get_session_c2_sinks(session_id: str) -> dict[str, Any]:
    """Retrieve consolidated status and telemetry across all protocol sinks."""
    manager = get_manager()
    session = manager.get_session(session_id)

    from ..network.c2_responder import get_c2_responder
    from ..network.dns_tunneling import get_dns_tunneling_engine

    responder = get_c2_responder(session_id)
    dns_engine = get_dns_tunneling_engine()

    fake_services_summary: dict[str, Any] = {}
    if session:
        fake_services_summary = session.get_fake_services_summary()
    else:
        # Check vault if session is archived
        fake_services_summary = {
            "smtp_messages": 0,
            "irc_messages": 0,
            "captured_credentials": [],
            "captured_files": [],
            "captured_ntlm": [],
            "ports": {"smtp": 20001, "irc": 20002, "ftp": 20003, "smb": 20004},
        }

    # Extract any C2 fingerprints detected from session network sinks or events
    c2_fingerprints: list[dict[str, Any]] = []
    if session:
        for ev in session.events_history:
            if ev.target and ev.target.details and "c2_fingerprint" in ev.target.details:
                fp = ev.target.details["c2_fingerprint"]
                if fp not in c2_fingerprints:
                    c2_fingerprints.append(fp)

    return {
        "session_id": session_id,
        "fake_services": fake_services_summary,
        "c2_fingerprints": c2_fingerprints,
        "c2_rules_count": len([r for r in responder.rules if r.enabled]),
        "c2_activity_count": len(responder.activity_log),
        "dns_tunneling_count": len(dns_engine.interaction_history),
        "dns_tunneling_history": [m.to_dict() for m in dns_engine.interaction_history[-10:]],
    }


# ---------------------------------------------------------------------------
# Phase P3: Ghost C2 Autonomous Responder, Sinkhole Router & RAT Config Extractor
# ---------------------------------------------------------------------------


class SinkholeRequest(BaseModel):
    indicator: str = Field(..., description="Target domain or IP address to sinkhole or release")
    action: str = Field(default="sinkhole", description="'sinkhole' to redirect to Ghost C2, 'release' to restore")


class MockResponseRequest(BaseModel):
    stream_id: str | None = Field(default=None, description="Stream ID or destination domain")
    body_b64: str | None = Field(default=None, description="Base64 encoded response body")
    body_text: str | None = Field(default=None, description="Raw text response body")
    content_type: str = Field(default="text/plain", description="MIME content type")
    status_code: int = Field(default=200, ge=100, le=599)
    delay_ms: int = Field(default=0, ge=0, le=30000)


@router.post("/{session_id}/network/sinkhole")
async def toggle_session_sinkhole(session_id: str, payload: SinkholeRequest) -> dict[str, Any]:
    """Redirect an outbound C2 domain or IP to the Ghost C2 autonomous synthetic responder."""
    import base64
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    from ..network.c2_responder import C2Rule, get_c2_responder
    responder = get_c2_responder(session_id)

    indicator_clean = payload.indicator.strip().lower()
    action = payload.action.strip().lower()
    rule_id = f"ghost_sinkhole_{indicator_clean.replace('.', '_')}"

    if not hasattr(session, "sinkholed_indicators"):
        session.sinkholed_indicators = set()

    if action == "sinkhole":
        session.sinkholed_indicators.add(indicator_clean)
        rule = C2Rule(
            id=rule_id,
            name=f"Ghost C2 Synthetic ({indicator_clean})",
            protocol="all",
            method="*",
            path_pattern=r"^/.*$",
            status_code=200,
            response_headers={
                "Server": "nginx/1.24.0 (Ghost C2)",
                "Content-Type": "application/octet-stream",
                "X-Ghost-C2-Sinkhole": "Active",
            },
            response_body=base64.b64encode(b"OK\r\n").decode("ascii"),
            is_base64=True,
            delay_ms=20,
            enabled=True,
        )
        responder.add_rule(rule)

        from ..telemetry.models import GuestEvent, EventTarget
        session.events_history.append(
            GuestEvent(
                session_id=session_id,
                seq=len(session.events_history) + 1,
                relative_sec=getattr(session, "duration_sec", 0.0),
                category="network",
                action="sinkhole",
                severity="suspicious",
                source="ghost_c2",
                target=EventTarget(
                    domain=indicator_clean,
                    description=f"Ghost C2: Redirected {indicator_clean} to synthetic 200 OK responder",
                    details={"indicator": indicator_clean, "action": "sinkhole", "status": "active"},
                ),
            )
        )

        return {
            "success": True,
            "indicator": indicator_clean,
            "status": "sinkholed",
            "active_sinkholes": sorted(list(session.sinkholed_indicators)),
        }
    else:
        session.sinkholed_indicators.discard(indicator_clean)
        responder.delete_rule(rule_id)
        return {
            "success": True,
            "indicator": indicator_clean,
            "status": "released",
            "active_sinkholes": sorted(list(session.sinkholed_indicators)),
        }


@router.post("/{session_id}/network/mock_response")
async def inject_mock_c2_response(session_id: str, payload: MockResponseRequest) -> dict[str, Any]:
    """Inject a simulated adversary response to test malware behavior under specific command inputs."""
    import base64
    import uuid
    from datetime import datetime, timezone
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    from ..network.c2_responder import C2Rule, get_c2_responder
    responder = get_c2_responder(session_id)

    raw_body_bytes = b""
    if payload.body_b64:
        try:
            raw_body_bytes = base64.b64decode(payload.body_b64)
        except Exception:
            raw_body_bytes = payload.body_b64.encode()
    elif payload.body_text is not None:
        raw_body_bytes = payload.body_text.encode()

    rule_id = f"mock_{payload.stream_id or str(uuid.uuid4())[:8]}"
    rule = C2Rule(
        id=rule_id,
        name=f"Mock Response ({payload.stream_id or 'Ad-hoc'})",
        protocol="all",
        method="*",
        path_pattern=r"^/.*$",
        status_code=payload.status_code,
        response_headers={
            "Content-Type": payload.content_type,
            "Server": "nginx/1.24.0 (Ghost C2)",
            "X-Ghost-Mock": "True",
        },
        response_body=base64.b64encode(raw_body_bytes).decode("ascii"),
        is_base64=True,
        delay_ms=payload.delay_ms,
        enabled=True,
    )
    responder.add_rule(rule)

    sink_entry = NetworkSinkEntry(
        id=f"ghost_resp_{int(time.time()*1000)}",
        timestamp=datetime.now(timezone.utc).isoformat(),
        relative_sec=getattr(session, "duration_sec", 0.0),
        type="http",
        request=f"GHOST_C2_DISPATCH -> {payload.stream_id or 'all'}",
        response=f"HTTP/1.1 {payload.status_code} OK (Ghost C2 Mock)",
        pid=0,
        bytes=len(raw_body_bytes),
        status="synthetic_mock",
        response_body=raw_body_bytes.decode("latin-1", errors="replace"),
        headers={"Content-Type": payload.content_type, "X-Ghost-C2": "Synthetic"},
    )
    session.network_sinks.append(sink_entry)

    return {
        "success": True,
        "rule_id": rule_id,
        "stream_id": payload.stream_id,
        "status_code": payload.status_code,
        "bytes_sent": len(raw_body_bytes),
    }


@router.get("/{session_id}/network/ghost_c2")
async def get_session_ghost_c2_status(session_id: str) -> dict[str, Any]:
    """Retrieve Ghost C2 sinkhole status and active synthetic rules."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    from ..network.c2_responder import get_c2_responder
    responder = get_c2_responder(session_id)

    return {
        "session_id": session_id,
        "enabled": True,
        "active_sinkholes": sorted(list(getattr(session, "sinkholed_indicators", set()))),
        "rules_count": len(responder.rules),
        "interactions_count": len(responder.activity_log),
    }


@router.get("/{session_id}/rat_config")
async def get_session_rat_config(session_id: str) -> dict[str, Any]:
    """Automatically extract C2 servers, ports, encryption keys, and campaign IDs for top RAT/stealer families."""
    import base64
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        try:
            from ..db.vault import ThreatVault
            entry = ThreatVault.get_instance().get_entry(session_id)
            if entry:
                return {
                    "session_id": session_id,
                    "detected": bool(entry.detected_rat),
                    "rat_family": entry.detected_rat or None,
                    "config": {},
                }
        except Exception:
            pass
        raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    from ..analysis.rat_config import RatConfigExtractor

    # 1. Check sample bytes
    if session.sample_bytes:
        cfg = RatConfigExtractor.scan_data(session.sample_bytes)
        if cfg:
            return cfg.model_dump()

    # 2. Check process memory dumps
    for dump_key, dump_val in getattr(session, "process_memory_dumps", {}).items():
        if isinstance(dump_val, dict) and "content_b64" in dump_val:
            data = base64.b64decode(dump_val["content_b64"])
            cfg = RatConfigExtractor.scan_data(data)
            if cfg:
                return cfg.model_dump()

    # 3. Check process strings
    for pid, strings_list in getattr(session, "process_strings", {}).items():
        blob = "\n".join(strings_list)
        cfg = RatConfigExtractor.scan_data(blob)
        if cfg:
            return cfg.model_dump()

    # 4. Check dropped artifacts
    for art_path, art in getattr(session, "dropped_artifacts", {}).items():
        if hasattr(art, "sample_bytes") and art.sample_bytes:
            cfg = RatConfigExtractor.scan_data(art.sample_bytes)
            if cfg:
                return cfg.model_dump()

    # 5. Check network sinks
    net_text = "\n".join(
        f"{s.request} {s.response} {s.response_body or ''}" for s in getattr(session, "network_sinks", [])
    )
    if net_text:
        cfg = RatConfigExtractor.scan_data(net_text)
        if cfg:
            return cfg.model_dump()

    # 6. Check events history descriptions/details
    events_lines = []
    for e in getattr(session, "events_history", []):
        desc = getattr(e, "description", None)
        if not desc:
            cat = getattr(e, "category", "")
            act = getattr(e, "action", "")
            desc = f"{cat}:{act}" if (cat or act) else ""
        details = getattr(e, "details", "") or ""
        events_lines.append(f"{desc} {details}".strip())
    events_text = "\n".join(events_lines)
    if events_text:
        cfg = RatConfigExtractor.scan_data(events_text)
        if cfg:
            return cfg.model_dump()

    return {"detected": False}


# ---------------------------------------------------------------------------
# Phase 21: DuckDB Columnar Engine, OCSF/ECS, Case Bundles, SOAR & Notes
# ---------------------------------------------------------------------------


class SqlQueryRequest(BaseModel):
    query: str = Field(..., description="Read-only SQL query against events and network_sinks")
    timeout_ms: int = Field(default=1000, ge=50, le=10000, description="Max execution timeout in ms")


class ForwardRequest(BaseModel):
    target: str = Field(..., description="Destination target: elasticsearch, opensearch, splunk, wazuh, thehive, webhook")
    config: dict[str, Any] = Field(default_factory=dict, description="Target configuration (endpoint, api_key, secret, index_name)")
    dry_run: bool = Field(default=False, description="Validate configuration and payload without network delivery")


class CreateNoteRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    content: str = Field(..., min_length=1)
    author: str = Field(default="")
    tags: list[str] = Field(default_factory=list)
    severity: str = Field(default="info")
    timestamp_anchor: str = Field(default="", description="Keyframe timestamp anchor (e.g. T+12s)")
    keyframe_sec: float | None = Field(default=None, description="Optional keyframe timestamp in seconds")


def _resolve_session_context(session_id: str, manager: SessionManager) -> tuple[Path, dict[str, Any]]:
    """Locates the session folder and reads structured report data from memory, disk, or vault."""
    session_id = _validate_session_id_or_400(session_id)
    session = manager.get_session(session_id)
    session_dir = session.session_dir if session else _resolve_contained_session_dir(manager.sessions_dir, session_id)
    report_file = session_dir / "report.json"

    if report_file.exists() and not (session and session.status.state.is_active):
        try:
            report_data = json.loads(report_file.read_text(encoding="utf-8"))
            return session_dir, report_data
        except Exception:
            pass

    if session:
        try:
            from ..analysis.reporter import generate_forensic_report
            dropped_list = [
                art.to_dict() if hasattr(art, "to_dict") else art
                for art in getattr(session, "dropped_artifacts", {}).values()
            ]
            session_iocs = session.get_iocs().to_dict() if hasattr(session, "get_iocs") else None
            hv_summary = (
                session.honey_vault.get_summary()
                if getattr(session, "honey_vault", None) and hasattr(session.honey_vault, "get_summary")
                else None
            )
            os_prof = (
                session.config.os_profile.value
                if getattr(session, "config", None) and getattr(session.config, "os_profile", None)
                else None
            )
            report_data, _ = generate_forensic_report(
                session_id=session_id,
                events=session.events_history,
                network_sinks=session.network_sinks,
                static_result=getattr(session, "static_result", None),
                output_dir=session_dir,
                dropped_artifacts=dropped_list,
                iocs=session_iocs,
                sample_name=getattr(session, "sample_name", None),
                honey_vault=hv_summary,
                os_profile=os_prof,
            )
            return session_dir, report_data
        except Exception as exc:
            logger.warning("Failed on-demand report generation for live session %s: %s", session_id, exc)

    rebuilt = _rebuild_report_from_vault(session_id, manager)
    if rebuilt:
        return rebuilt[0], rebuilt[1]

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Detonation session {session_id} not found in active memory or Threat Vault",
    )


@router.get("/{session_id}/sql/presets")
async def get_session_sql_presets(session_id: str) -> dict[str, Any]:
    """Retrieve predefined threat hunting SQL queries."""
    manager = get_manager()
    _resolve_session_context(session_id, manager)
    return {
        "session_id": session_id,
        "presets": SQL_PRESETS,
    }


@router.post("/{session_id}/sql")
async def execute_session_sql(session_id: str, req: SqlQueryRequest) -> dict[str, Any]:
    """Execute a sandboxed, read-only SQL query against the session's columnar DuckDB tables."""
    manager = get_manager()
    session_dir, report_data = _resolve_session_context(session_id, manager)

    # Ensure parquet files exist
    events_pq = session_dir / "events.parquet"
    network_pq = session_dir / "network.parquet"
    if not events_pq.exists() or not network_pq.exists():
        session = manager.get_session(session_id)
        if session:
            ev_list = session.events_history
            sink_list = session.network_sinks
        else:
            ev_list = [GuestEvent.from_dict(e, default_session_id=session_id) for e in report_data.get("timeline", [])]
            sink_list = [NetworkSinkEntry.from_dict(s) for s in report_data.get("network_sinks", [])]
        export_session_to_parquet(session_dir, ev_list, sink_list)

    engine = DuckDBAnalyticsEngine(session_dir)
    try:
        return engine.execute_query(req.query, timeout_ms=req.timeout_ms)
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Query error: {exc}")


@router.get("/{session_id}/parquet/{table_name}")
async def download_session_parquet(session_id: str, table_name: str) -> Response:
    """Download columnar Parquet telemetry tables ('events' or 'network_sinks')."""
    manager = get_manager()
    session_dir, report_data = _resolve_session_context(session_id, manager)

    clean_name = table_name.lower().replace(".parquet", "")
    if clean_name not in ("events", "network_sinks", "network"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Table name must be 'events' or 'network_sinks'",
        )

    file_name = "events.parquet" if clean_name == "events" else "network.parquet"
    target_pq = session_dir / file_name

    if not target_pq.exists():
        session = manager.get_session(session_id)
        if session:
            ev_list = session.events_history
            sink_list = session.network_sinks
        else:
            ev_list = [GuestEvent.from_dict(e, default_session_id=session_id) for e in report_data.get("timeline", [])]
            sink_list = [NetworkSinkEntry.from_dict(s) for s in report_data.get("network_sinks", [])]
        export_session_to_parquet(session_dir, ev_list, sink_list)

    if not target_pq.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Parquet table {file_name} unavailable")

    return FileResponse(
        target_pq,
        media_type="application/octet-stream",
        filename=f"{session_id}_{file_name}",
    )


@router.get("/{session_id}/export/ocsf")
async def export_session_ocsf(session_id: str, format: str = "json") -> Response:
    """Export normalized Open Cybersecurity Schema Framework (OCSF v1.1.0) JSON or NDJSON."""
    manager = get_manager()
    session_dir, report_data = _resolve_session_context(session_id, manager)

    session = manager.get_session(session_id)
    if session:
        ev_list = session.events_history
        sink_list = session.network_sinks
    else:
        ev_list = [GuestEvent.from_dict(e, default_session_id=session_id) for e in report_data.get("timeline", [])]
        sink_list = [NetworkSinkEntry.from_dict(s) for s in report_data.get("network_sinks", [])]

    verdict = report_data.get("verdict")

    if format.lower() == "ndjson":
        content = events_to_ocsf_ndjson(ev_list, sink_list, verdict=verdict)
        media_type = "application/x-ndjson"
        filename = f"{session_id}_ocsf.ndjson"
    else:
        records = events_to_ocsf(ev_list, sink_list, verdict=verdict)
        content = json.dumps(records, indent=2)
        media_type = "application/json"
        filename = f"{session_id}_ocsf.json"

    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/{session_id}/export/ecs")
async def export_session_ecs(session_id: str, format: str = "json") -> Response:
    """Export normalized Elastic Common Schema (ECS v8.x) JSON or NDJSON."""
    manager = get_manager()
    session_dir, report_data = _resolve_session_context(session_id, manager)

    session = manager.get_session(session_id)
    if session:
        ev_list = session.events_history
        sink_list = session.network_sinks
    else:
        ev_list = [GuestEvent.from_dict(e, default_session_id=session_id) for e in report_data.get("timeline", [])]
        sink_list = [NetworkSinkEntry.from_dict(s) for s in report_data.get("network_sinks", [])]

    verdict = report_data.get("verdict")

    if format.lower() == "ndjson":
        content = events_to_ecs_ndjson(ev_list, sink_list, verdict=verdict)
        media_type = "application/x-ndjson"
        filename = f"{session_id}_ecs.ndjson"
    else:
        records = events_to_ecs(ev_list, sink_list, verdict=verdict)
        content = json.dumps(records, indent=2)
        media_type = "application/json"
        filename = f"{session_id}_ecs.json"

    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/{session_id}/export/stix")
@router.get("/{session_id}/export/stix2")
@router.get("/{session_id}/stix2")
async def export_session_stix(session_id: str) -> Response:
    """Export complete OASIS STIX 2.1 Threat Intelligence JSON bundle."""
    manager = get_manager()
    _, report_data = _resolve_session_context(session_id, manager)
    stix_json = export_stix_json(report_data)
    return Response(
        content=stix_json,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{session_id}_stix2.1.json"'},
    )


@router.get("/{session_id}/export/misp")
async def export_session_misp(session_id: str) -> Response:
    """Export MISP 2.4 Threat Intelligence JSON event."""
    manager = get_manager()
    _, report_data = _resolve_session_context(session_id, manager)
    misp_json = export_misp_json(report_data)
    return Response(
        content=misp_json,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{session_id}_misp2.4.json"'},
    )


@router.get("/{session_id}/export/openioc")
async def export_session_openioc(session_id: str) -> Response:
    """Export Mandiant OpenIOC 1.1 XML document."""
    manager = get_manager()
    _, report_data = _resolve_session_context(session_id, manager)
    xml_content = export_openioc_xml(report_data)
    return Response(
        content=xml_content,
        media_type="application/xml",
        headers={"Content-Disposition": f'attachment; filename="{session_id}_openioc.xml"'},
    )


@router.get("/{session_id}/export/bundle")
async def export_session_case_bundle(
    session_id: str,
    user: User = Depends(require_analyst),
) -> Response:
    """Download a cryptographically signed, verifiable .openware case bundle archive."""
    from ..reporting.case_bundle import validate_safe_session_id

    try:
        validate_safe_session_id(session_id)
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))

    manager = get_manager()
    session_dir, _ = _resolve_session_context(session_id, manager)
    # Materialize any vault-stored analyst notes onto disk so exported bundles always include notes.json
    _load_session_notes_with_vault(session_id, session_dir, materialize=True)
    bundle_path = build_case_bundle(session_dir, session_id)
    _audit_session_action(user, "export_bundle", f"/api/v1/sessions/{session_id}/export/bundle", 200)
    return FileResponse(
        bundle_path,
        media_type="application/gzip",
        filename=f"{session_id}.openware",
    )


@router.get("/{session_id}/export/artifacts.zip")
async def export_session_artifacts_zip(
    session_id: str,
    user: User = Depends(require_analyst),
) -> Response:
    """Download an archive of all carved secondary payloads, dropped files, and memory dumps, defanged with non-executable permissions."""
    import hashlib
    import io
    import zipfile
    from datetime import datetime, timezone

    manager = get_manager()
    session_dir, report_data = _resolve_session_context(session_id, manager)
    live_session = manager.get_session(session_id)

    buf = io.BytesIO()
    manifest_artifacts: list[dict[str, Any]] = []

    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # 1. Carved process memory dumps
        dump_dirs = [session_dir / "dumps", session_dir / "memory_dumps"]
        for d_dir in dump_dirs:
            if d_dir.exists() and d_dir.is_dir():
                for dump_file in sorted(d_dir.iterdir()):
                    if dump_file.is_file():
                        content = dump_file.read_bytes()
                        sha256 = hashlib.sha256(content).hexdigest()
                        defanged_name = f"{dump_file.name}.dmp.malware" if not dump_file.name.endswith(".malware") else dump_file.name
                        zf.writestr(f"dumps/{defanged_name}", content)
                        manifest_artifacts.append({
                            "name": dump_file.name,
                            "defanged_path": f"dumps/{defanged_name}",
                            "source_type": "memory_dump",
                            "size_bytes": len(content),
                            "sha256": sha256,
                        })

        # 2. Dropped artifacts on disk
        artifacts_dir = session_dir / "artifacts"
        if artifacts_dir.exists() and artifacts_dir.is_dir():
            for art_file in sorted(artifacts_dir.iterdir()):
                if art_file.is_file():
                    content = art_file.read_bytes()
                    sha256 = hashlib.sha256(content).hexdigest()
                    defanged_name = f"{art_file.name}.malware" if not art_file.name.endswith(".malware") else art_file.name
                    zf.writestr(f"artifacts/{defanged_name}", content)
                    manifest_artifacts.append({
                        "name": art_file.name,
                        "defanged_path": f"artifacts/{defanged_name}",
                        "source_type": "dropped_file",
                        "size_bytes": len(content),
                        "sha256": sha256,
                    })

        # 3. In-memory live session dropped artifacts and secondary payloads
        if live_session:
            all_arts = list(getattr(live_session, "dropped_artifacts", {}).values())
            for sec_art in getattr(live_session, "secondary_payloads", {}).values():
                if sec_art not in all_arts:
                    all_arts.append(sec_art)

            for art in all_arts:
                art_name = Path(getattr(art, "path", "payload.bin")).name
                content = getattr(art, "raw_content", b"") or getattr(art, "content", b"")
                if not content and getattr(art, "disk_path", None) and Path(art.disk_path).exists():
                    try:
                        content = Path(art.disk_path).read_bytes()
                    except Exception:
                        pass
                if content:
                    sha256 = hashlib.sha256(content).hexdigest()
                    if not any(m["sha256"] == sha256 for m in manifest_artifacts):
                        defanged_name = f"{art_name}.malware" if not art_name.endswith(".malware") else art_name
                        zf.writestr(f"artifacts/{defanged_name}", content)
                        manifest_artifacts.append({
                            "name": art_name,
                            "defanged_path": f"artifacts/{defanged_name}",
                            "source_type": "carved_payload",
                            "size_bytes": len(content),
                            "sha256": sha256,
                        })

        # 4. If no carved files existed yet, create a baseline defanged sample entry from session context
        if not manifest_artifacts:
            sample_info = report_data.get("sample", {})
            sample_name = sample_info.get("name", "sample.bin")
            sample_content = b""
            sample_fp = session_dir / sample_name
            if sample_fp.exists():
                sample_content = sample_fp.read_bytes()
            elif live_session and getattr(live_session, "sample_bytes", None):
                sample_content = live_session.sample_bytes
            else:
                sample_content = f"# OpenWare Defanged Artifact Stub: {sample_name}\n".encode("utf-8")

            sha256 = hashlib.sha256(sample_content).hexdigest()
            defanged_name = f"{sample_name}.malware"
            zf.writestr(f"artifacts/{defanged_name}", sample_content)
            manifest_artifacts.append({
                "name": sample_name,
                "defanged_path": f"artifacts/{defanged_name}",
                "source_type": "primary_sample",
                "size_bytes": len(sample_content),
                "sha256": sha256,
            })

        # 5. Write artifacts_manifest.json
        manifest_data = {
            "session_id": session_id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_artifacts": len(manifest_artifacts),
            "defanged_extension": ".malware",
            "security_notice": "All executable binaries in this archive have been defanged with non-executable bits and .malware extension.",
            "artifacts": manifest_artifacts,
        }
        zf.writestr("artifacts_manifest.json", json.dumps(manifest_data, indent=2))

    _audit_session_action(user, "export_artifacts_zip", f"/api/v1/sessions/{session_id}/export/artifacts.zip", 200)
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{session_id}_defanged_artifacts.zip"'},
    )


@router.get("/{session_id}/export/rules.zip")
async def export_session_rules_zip(session_id: str) -> Response:
    """Export auto-synthesized Sigma, YARA, and Suricata detection rules with false-positive benchmarking."""
    import io
    import zipfile
    from datetime import datetime, timezone
    from ..analysis.rule_synthesizer import RuleSynthesizer

    manager = get_manager()
    session_dir, report_data = _resolve_session_context(session_id, manager)

    events = report_data.get("timeline", report_data.get("events", []))
    synthesizer = RuleSynthesizer()
    report = synthesizer.synthesize_from_session(session_id=session_id, events=events)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # Write Sigma, YARA, and Suricata rules
        for rule in report.rules:
            safe_name = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in rule.title)[:40] or rule.id
            if rule.rule_type == "sigma":
                fname = f"sigma/{safe_name}_{rule.id[:8]}.yml"
                zf.writestr(fname, rule.content)
            elif rule.rule_type == "yara":
                fname = f"yara/{safe_name}_{rule.id[:8]}.yar"
                zf.writestr(fname, rule.content)
            elif rule.rule_type == "suricata":
                fname = f"suricata/{safe_name}_{rule.id[:8]}.rules"
                zf.writestr(fname, rule.content)

        # Write README.txt
        val_summary = report.validation_summary or {}
        mitre_list = sorted(list({r.mitre_technique for r in report.rules if r.mitre_technique}))
        readme_text = (
            f"OpenWare Automated Detection Rule Package\n"
            f"=========================================\n"
            f"Session ID: {session_id}\n"
            f"Generated: {datetime.now(timezone.utc).isoformat()}\n"
            f"Total Rules Synthesized: {len(report.rules)}\n"
            f"Validated Rules: {val_summary.get('validated_rules', len(report.rules))}\n"
            f"Validation Pass Rate: {val_summary.get('validation_pass_rate', 100.0)}% (FP rate threshold <2%)\n\n"
            f"MITRE ATT&CK Techniques Covered:\n"
            f"{chr(10).join('- ' + t for t in mitre_list) if mitre_list else '- None'}\n\n"
            f"Directory Structure:\n"
            f"- sigma/    : Sigma YAML v2 execution detection rules\n"
            f"- yara/     : YARA memory and shellcode signatures\n"
            f"- suricata/ : Suricata IDS network stream inspection rules\n"
        )
        zf.writestr("README.txt", readme_text)

    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{session_id}_detection_rules.zip"'},
    )


@router.post("/{session_id}/forward")
async def forward_session(
    session_id: str,
    req: ForwardRequest,
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Forward normalized telemetry or alerts to external SIEM/SOAR platforms."""
    from urllib.parse import urlparse

    manager = get_manager()
    _, report_data = _resolve_session_context(session_id, manager)
    endpoint_raw = str((req.config or {}).get("endpoint") or "").strip()
    target_host = urlparse(endpoint_raw).hostname or "unset" if endpoint_raw else "unset"
    audit_endpoint = f"/api/v1/sessions/{session_id}/forward/{req.target.lower()}?host={target_host}"
    try:
        res = forward_session_telemetry(
            session_data=report_data,
            target=req.target,
            config=req.config,
            dry_run=req.dry_run,
        )
        _audit_session_action(
            user,
            action="forward_siem_dry_run" if req.dry_run else "forward_siem",
            endpoint=audit_endpoint,
            status_code=200 if res.get("success", True) else int(res.get("status_code") or 502),
        )
        return res
    except ValueError as ve:
        _audit_session_action(
            user,
            action="forward_siem_blocked",
            endpoint=audit_endpoint,
            status_code=400,
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))
    except Exception as exc:
        _audit_session_action(
            user,
            action="forward_siem_error",
            endpoint=audit_endpoint,
            status_code=500,
        )
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=f"Forwarding error: {exc}")


def _load_session_notes_with_vault(
    session_id: str,
    session_dir: Path,
    materialize: bool = False,
) -> list[AnalystNote]:
    """Load notes from disk, hydrating from ThreatVault full_bundle when notes.json is absent/empty."""
    disk_notes = load_notes(session_dir, session_id=session_id)
    if disk_notes:
        return disk_notes
    try:
        from ..db.vault import ThreatVault
        vault_notes_raw = ThreatVault.get_instance().get_entry_notes(session_id)
        if vault_notes_raw:
            hydrated = [
                AnalystNote.from_dict(item, default_session_id=session_id)
                for item in vault_notes_raw
                if isinstance(item, dict)
            ]
            # Keep notes.json warm when session_dir exists or mutating endpoints need disk state
            if (session_dir.exists() or materialize) and hydrated:
                for n in reversed(hydrated):
                    save_note(session_dir, n)
                return load_notes(session_dir, session_id=session_id)
            return hydrated
    except Exception as exc:
        logger.debug("Vault note fallback skipped for %s: %s", session_id, exc)
    return disk_notes


def _sync_notes_to_vault(session_id: str, session_dir: Path) -> None:
    """Persist updated notes list to ThreatVault when the session is archived."""
    try:
        from ..db.vault import ThreatVault
        current = [n.to_dict() for n in load_notes(session_dir, session_id=session_id)]
        ThreatVault.get_instance().sync_entry_notes(session_id, current)
    except Exception as exc:
        logger.debug("Vault note sync skipped for %s: %s", session_id, exc)


@router.get("/{session_id}/notes")
async def get_session_notes(session_id: str) -> dict[str, Any]:
    """Retrieve all analyst notes recorded for this session."""
    manager = get_manager()
    session_dir, _ = _resolve_session_context(session_id, manager)
    notes = _load_session_notes_with_vault(session_id, session_dir)
    return {
        "session_id": session_id,
        "notes": [n.to_dict() for n in notes],
        "count": len(notes),
    }


@router.post("/{session_id}/notes")
async def create_session_note(
    session_id: str,
    req: CreateNoteRequest,
    user: User = Depends(require_analyst),
) -> dict[str, Any]:
    """Add a new analyst note to this session."""
    import uuid
    from datetime import datetime, timezone

    manager = get_manager()
    session_dir, _ = _resolve_session_context(session_id, manager)
    # Hydrate any vault-archived notes first so saving doesn't clobber archived notes
    _load_session_notes_with_vault(session_id, session_dir, materialize=True)
    anchor = req.timestamp_anchor or (f"T+{round(req.keyframe_sec, 1)}s" if req.keyframe_sec is not None else "")
    resolved_author = (req.author or "").strip() or (user.user_id if user and user.user_id else "SecOps Analyst")
    note = AnalystNote(
        id=f"note_{uuid.uuid4().hex[:8]}",
        session_id=session_id,
        created_at=datetime.now(timezone.utc).isoformat(),
        author=resolved_author,
        title=req.title,
        content=req.content,
        tags=req.tags,
        severity=req.severity,
        timestamp_anchor=anchor,
    )
    saved = save_note(session_dir, note)
    _sync_notes_to_vault(session_id, session_dir)
    return {
        "session_id": session_id,
        "status": "created",
        "note": saved.to_dict(),
    }


@router.put("/{session_id}/notes/{note_id}")
async def update_session_note(session_id: str, note_id: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Update fields on an existing analyst note."""
    manager = get_manager()
    session_dir, _ = _resolve_session_context(session_id, manager)
    _load_session_notes_with_vault(session_id, session_dir, materialize=True)
    updated = update_note(session_dir, note_id, payload)
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Note {note_id} not found")
    _sync_notes_to_vault(session_id, session_dir)
    return {
        "session_id": session_id,
        "status": "updated",
        "note": updated.to_dict(),
    }


@router.delete("/{session_id}/notes/{note_id}")
async def delete_session_note(session_id: str, note_id: str) -> dict[str, Any]:
    """Delete an analyst note by ID."""
    manager = get_manager()
    session_dir, _ = _resolve_session_context(session_id, manager)
    _load_session_notes_with_vault(session_id, session_dir, materialize=True)
    deleted = delete_note(session_dir, note_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Note {note_id} not found")
    _sync_notes_to_vault(session_id, session_dir)
    return {
        "session_id": session_id,
        "status": "deleted",
        "note_id": note_id,
    }


@router.get("/{session_id}/similarity")
async def get_session_similarity(
    session_id: str,
    limit: int = Query(default=10, ge=1, le=50, description="Max similar sessions to return"),
) -> dict[str, Any]:
    """Retrieve fuzzy and behavioral similarity hashes and find similar historical vault sessions."""
    manager = get_manager()
    session_dir, report_data = _resolve_session_context(session_id, manager)

    static_sa = report_data.get("static_analysis") or {}
    sa_hashes = static_sa.get("hashes") or {}
    sim_h = static_sa.get("similarity_hashes") or {}

    imphash = str(sim_h.get("imphash") or sa_hashes.get("imphash") or "")
    ssdeep_val = str(sim_h.get("ssdeep") or sa_hashes.get("ssdeep") or "")
    tlsh_val = str(sim_h.get("tlsh") or sa_hashes.get("tlsh") or "")

    tech_list = report_data.get("verdict", {}).get("mitreTechniques") or []
    attack_seq_hash, tech_seq = compute_attack_sequence_hash(tech_list)

    similarity_hashes = SimilarityHashes(
        imphash=imphash,
        ssdeep=ssdeep_val,
        tlsh=tlsh_val,
        attack_sequence_hash=attack_seq_hash,
        technique_sequence=tech_seq,
    )

    similar = find_similar_sessions(session_id, limit=limit)

    return {
        "session_id": session_id,
        "similarity_hashes": similarity_hashes.to_dict(),
        "similar_sessions": similar,
        "count": len(similar),
    }


@router.get("/{session_id}/malpedia")
async def get_session_malpedia(session_id: str) -> dict[str, Any]:
    """Retrieve normalized Malpedia malware family attribution intelligence for this session."""
    manager = get_manager()
    session_dir, report_data = _resolve_session_context(session_id, manager)

    verdict_data = report_data.get("verdict") or {}
    static_sa = report_data.get("static_analysis") or {}

    enriched = enrich_verdict_with_malpedia(verdict=verdict_data, static_sa=static_sa)

    return {
        "session_id": session_id,
        "malpedia": enriched.get("malpedia"),
    }


class ForkSessionRequest(BaseModel):
    branch_name: str = Field(default="", description="Human-readable branch label")
    time_shift_sec: int = Field(default=0, ge=0, description="Time fast-forward jump in seconds")
    c2_responder_rule: dict[str, Any] | None = Field(default=None, description="Custom simulated C2 responder rule")
    simulated_input: str | dict[str, Any] = Field(default="", description="Simulated user or agent input keystrokes/stdin or dict with execute_target")
    description: str = Field(default="", description="Analyst reason or branch notes")


@router.post("/{session_id}/fork")
async def fork_session_endpoint(
    session_id: str,
    payload: ForkSessionRequest,
) -> dict[str, Any]:
    """Branch a running or completed session at timestamp T into a child fork."""
    manager = get_manager()
    try:
        from ..hypervisor.models import ForkOptions
        options = ForkOptions(
            branch_name=payload.branch_name,
            time_shift_sec=payload.time_shift_sec,
            c2_responder_rule=payload.c2_responder_rule,
            simulated_input=payload.simulated_input,
            description=payload.description,
        )
        child = await manager.fork_session(session_id, options)
        return {
            "status": "forked",
            "parent_session_id": session_id,
            "child_session_id": child.session_id,
            "branch_name": child.fork_metadata.branch_name if child.fork_metadata else payload.branch_name,
            "vnc_port": child.vnc_port,
            "ws_port": child.ws_port,
            "vnc_path": _session_vnc_path(child.session_id, child),
            "vnc_url": _session_vnc_path(child.session_id, child),
            "fork_metadata": child.fork_metadata.to_dict() if child.fork_metadata else None,
        }
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Parent session {session_id} not found")
    except Exception as exc:
        logger.error("Fork session failed: %s", exc)
        raise HTTPException(status_code=500, detail=f"Failed to fork session: {exc}")


@router.get("/{session_id}/forks")
async def get_session_forks_endpoint(session_id: str) -> dict[str, Any]:
    """Retrieve all child branches forked from this session."""
    manager = get_manager()
    forks = manager.get_session_forks(session_id)
    return {
        "session_id": session_id,
        "forks": forks,
        "count": len(forks),
    }


class DifferentialDetonateRequest(BaseModel):
    sample_sha256: str = Field(..., description="Target sample SHA256")
    profile_a: str = Field(default="linux_alpine", description="First OS/environment profile")
    profile_b: str = Field(default="linux_ubuntu", description="Second OS/environment profile")
    auto_start: bool = Field(default=False, description="Spawn both QEMU sandboxes immediately when sample bytes exist")


@router.post("/differential_detonate")
async def differential_detonate_endpoint(
    payload: DifferentialDetonateRequest,
) -> dict[str, Any]:
    """Queue parallel differential detonations of a sample under two distinct environment profiles."""
    from ..cluster.task_queue import DetonationTask, resolve_task_sample_bytes
    from ..db.vault import ThreatVault
    vault = ThreatVault.get_instance()
    entry = None
    with vault._connect() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT session_id FROM sessions WHERE sample_sha256 = ? LIMIT 1", (payload.sample_sha256,))
        row = cursor.fetchone()
        if row:
            entry = vault.get_entry(row["session_id"])

    manager = get_manager()
    sess_a_id = f"diff_a_{uuid.uuid4().hex[:6]}"
    sess_b_id = f"diff_b_{uuid.uuid4().hex[:6]}"

    from ..hypervisor.models import OSProfile, SessionConfig
    def _parse_profile(prof_str: str) -> OSProfile:
        p = prof_str.lower()
        if "ubuntu" in p:
            return OSProfile.LINUX_UBUNTU
        if "win11" in p or "windows_11" in p:
            return OSProfile.WINDOWS_11
        if "win" in p:
            return OSProfile.WINDOWS_10
        return OSProfile.LINUX_ALPINE

    prof_a = _parse_profile(payload.profile_a)
    prof_b = _parse_profile(payload.profile_b)

    sample_bytes, resolved_name = resolve_task_sample_bytes(
        DetonationTask(
            task_id="diff_lookup",
            tenant_id="default",
            sample_hash=payload.sample_sha256,
            filename=entry.sample_name if entry and entry.sample_name else "sample.bin",
        )
    )

    sample_path_a: Path | None = None
    sample_path_b: Path | None = None
    if sample_bytes:
        dir_a = manager.sessions_dir / sess_a_id
        dir_b = manager.sessions_dir / sess_b_id
        dir_a.mkdir(parents=True, exist_ok=True)
        dir_b.mkdir(parents=True, exist_ok=True)
        safe_name = Path(resolved_name or "sample.bin").name
        sample_path_a = dir_a / safe_name
        sample_path_b = dir_b / safe_name
        sample_path_a.write_bytes(sample_bytes)
        sample_path_b.write_bytes(sample_bytes)
        os.chmod(sample_path_a, 0o755)
        os.chmod(sample_path_b, 0o755)

    cfg_a = SessionConfig(
        session_id=sess_a_id,
        sample_path=sample_path_a,
        os_profile=prof_a,
        ram_mb=recommended_ram_mb_for_profile(prof_a),
        network_mode="offline" if "air_gapped" in payload.profile_a.lower() else "airgapped",
    )
    cfg_b = SessionConfig(
        session_id=sess_b_id,
        sample_path=sample_path_b,
        os_profile=prof_b,
        ram_mb=recommended_ram_mb_for_profile(prof_b),
        network_mode="offline" if "air_gapped" in payload.profile_b.lower() else "airgapped",
    )

    try:
        session_a = await manager.create_session(cfg_a)
        session_b = await manager.create_session(cfg_b)
        if entry:
            if entry.sample_name:
                session_a.sample_name = entry.sample_name
                session_b.sample_name = entry.sample_name
            if entry.sample_sha256:
                session_a.sample_sha256 = entry.sample_sha256
                session_b.sample_sha256 = entry.sample_sha256
        if sample_bytes:
            session_a.sample_bytes = sample_bytes
            session_b.sample_bytes = sample_bytes

        launch_status = "queued"
        if payload.auto_start:
            await session_a.initialize()
            await session_a.spawn()
            await session_b.initialize()
            await session_b.spawn()
            launch_status = "running"

        return {
            "status": launch_status,
            "sample_sha256": payload.sample_sha256,
            "session_a_id": session_a.session_id,
            "session_b_id": session_b.session_id,
            "profile_a": payload.profile_a,
            "profile_b": payload.profile_b,
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to queue differential detonation: {exc}")


class MemoryDumpRequest(BaseModel):
    synthetic: bool = False
    output_filename: str = ""


def _validate_dump_output_filename(raw_name: str, default_name: str) -> str:
    """Validate an output dump filename so it cannot escape the session memory directory."""
    name = (raw_name or "").strip() or default_name
    if Path(name).is_absolute() or ".." in Path(name).parts or "/" in name or "\\" in name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid dump output filename: {raw_name}",
        )
    return name


def _resolve_session_dump_path(session_dir: Path, dump_ref: str) -> Path:
    """Strictly resolve a dump reference inside session_dir/memory or session_dir/dumps."""
    import re

    ref = (dump_ref or "").strip()
    if not ref:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Memory dump path cannot be empty")
    if "\\" in ref or Path(ref).is_absolute() or re.match(r"^[A-Za-z]:[/\\]", ref):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Absolute or external dump paths are forbidden: {dump_ref}",
        )

    rel = Path(ref)
    if ".." in rel.parts or any(part in ("", ".") for part in rel.parts):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Path traversal is forbidden in memory dump path: {dump_ref}",
        )

    mem_root = (session_dir / "memory").resolve()
    dumps_root = (session_dir / "dumps").resolve()
    allowed_roots = (mem_root, dumps_root)

    def _ensure_contained(raw_candidate: Path, expected_root: Path) -> Path:
        resolved = raw_candidate.resolve()
        if resolved == expected_root or not resolved.is_relative_to(expected_root):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Dump path escapes allowed session directory: {dump_ref}",
            )
        return resolved

    if len(rel.parts) == 2 and rel.parts[0] in ("memory", "dumps"):
        root = mem_root if rel.parts[0] == "memory" else dumps_root
        resolved = _ensure_contained(session_dir / rel, root)
        if not resolved.is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Memory dump not found: {dump_ref}")
        return resolved

    if len(rel.parts) == 1:
        fname = rel.name
        checked: list[Path] = []
        for root in allowed_roots:
            raw_cand = (session_dir / root.name) / fname
            resolved = _ensure_contained(raw_cand, root)
            checked.append(resolved)
        for resolved in checked:
            if resolved.is_file():
                return resolved
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Memory dump not found: {dump_ref}")

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=f"Unsupported dump subdirectory: {dump_ref}",
    )


@router.post("/{session_id}/memory/dump")
async def trigger_memory_dump(
    session_id: str,
    payload: MemoryDumpRequest = Body(default_factory=MemoryDumpRequest),
) -> dict[str, Any]:
    """Capture raw physical memory dump from guest VM via QMP, or generate explicit synthetic fixture."""
    from ..hypervisor.memory_dump import capture_guest_memory_dump, generate_mock_memory_dump

    manager = get_manager()
    clean_id = _validate_session_id_or_400(session_id)
    session = manager.get_session(clean_id)

    if session:
        session_dir = session.session_dir
    else:
        session_dir = _resolve_contained_session_dir(settings.SESSIONS_DIR, clean_id)

    mem_dir = session_dir / "memory"
    mem_dir.mkdir(parents=True, exist_ok=True)

    timestamp = time.time()
    fname = _validate_dump_output_filename(payload.output_filename, f"dump_t{int(timestamp)}.raw")
    target_path = (mem_dir / fname).resolve()
    if not target_path.is_relative_to(mem_dir.resolve()):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid dump output target")

    if payload.synthetic:
        generate_mock_memory_dump(target_path, inject_hidden_proc=True, inject_malfind=True)
        is_synth = True
    elif session and session.status.state.is_active:
        try:
            target_path, timestamp = await capture_guest_memory_dump(
                session, output_filename=fname
            )
            is_synth = False
        except Exception as exc:
            logger.warning("QMP memory dump failed for session %s: %s", session_id, exc)
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"QMP physical memory dump failed: {exc}",
            )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Active live microVM session required for physical RAM dump (pass synthetic=true for demo fixture).",
        )

    return {
        "session_id": session_id,
        "dump_filename": target_path.name,
        "relative_path": f"memory/{target_path.name}",
        "dump_path": str(target_path.resolve()),
        "size_bytes": target_path.stat().st_size,
        "created_at": target_path.stat().st_mtime,
        "is_synthetic": is_synth,
    }


def _resolve_memory_session_dir(session_id: str, manager: SessionManager, session: HypervisorSession | None) -> Path:
    clean_id = _validate_session_id_or_400(session_id)
    if session:
        return session.session_dir
    s_dir = _resolve_contained_session_dir(settings.SESSIONS_DIR, clean_id)
    if s_dir.exists():
        return s_dir
    m_dir = _resolve_contained_session_dir(manager.sessions_dir, clean_id)
    if m_dir.exists():
        return m_dir
    return s_dir


@router.get("/{session_id}/memory/dumps")
async def get_session_memory_dumps(session_id: str) -> list[dict[str, Any]]:
    """List all captured memory dumps for a session."""
    from ..hypervisor.memory_dump import list_memory_dumps

    manager = get_manager()
    session = manager.get_session(session_id)
    session_dir = _resolve_memory_session_dir(session_id, manager, session)

    return list_memory_dumps(session_dir)


class MemoryScanRequest(BaseModel):
    filename: str = ""
    os_profile: str = "windows_10"
    synthetic: bool = False


@router.post("/{session_id}/memory/scan")
async def scan_session_memory_dump(
    session_id: str,
    payload: MemoryScanRequest = Body(default_factory=MemoryScanRequest),
) -> dict[str, Any]:
    """Execute Volatility 3 introspection or clean-room raw VAD scan on a captured guest memory dump."""
    from ..analysis.volatility_engine import VolatilityEngine
    from ..hypervisor.memory_dump import generate_mock_memory_dump, list_memory_dumps

    manager = get_manager()
    session = manager.get_session(session_id)
    session_dir = _resolve_memory_session_dir(session_id, manager, session)
    mem_dir = session_dir / "memory"

    target_file: Path | None = None
    if payload.filename.strip():
        target_file = _resolve_session_dump_path(session_dir, payload.filename.strip())
    else:
        existing = list_memory_dumps(session_dir)
        if existing:
            rel_or_name = str(existing[-1].get("relative_path") or existing[-1]["filename"])
            target_file = _resolve_session_dump_path(session_dir, rel_or_name)

    if not target_file or not target_file.exists():
        if payload.synthetic:
            mem_dir.mkdir(parents=True, exist_ok=True)
            target_file = mem_dir / f"dump_t{int(time.time())}.raw"
            generate_mock_memory_dump(target_file, inject_hidden_proc=True, inject_malfind=True)
        else:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No captured memory dumps found for this session. Capture a QMP RAM dump or inspect a process (/proc/<pid>/mem) first.",
            )

    engine = VolatilityEngine()
    result = engine.analyze_dump(target_file, os_profile=payload.os_profile)
    return result.to_dict()


class MemoryDiffRequest(BaseModel):
    dump_t1: str
    dump_t2: str


@router.post("/{session_id}/memory/diff")
async def diff_session_memory_dumps(
    session_id: str,
    payload: MemoryDiffRequest,
) -> dict[str, Any]:
    """Execute temporal differential analysis between two guest memory dumps (T1 <-> T2)."""
    from ..analysis.memory_diff import compare_memory_dumps

    manager = get_manager()
    session = manager.get_session(session_id)
    session_dir = _resolve_memory_session_dir(session_id, manager, session)

    p1 = _resolve_session_dump_path(session_dir, payload.dump_t1)
    p2 = _resolve_session_dump_path(session_dir, payload.dump_t2)

    try:
        report = compare_memory_dumps(p1, p2, session_id=session_id)
        return report.to_dict()
    except Exception as exc:
        logger.exception("Memory diff error: %s", exc)
        raise HTTPException(status_code=500, detail=f"Memory diff failed: {exc}")


def _load_synthesis_telemetry(session_id: str, manager: SessionManager) -> tuple[Path, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], str]:
    """Gather events, network sinks, dropped artifacts, and sample name from live session, Vault, or report.json."""
    session = manager.get_session(session_id)
    events: list[dict[str, Any]] = []
    network_sinks: list[dict[str, Any]] = []
    dropped_artifacts: list[dict[str, Any]] = []
    sample_name = ""

    session_dir = session.session_dir if session else (manager.sessions_dir / session_id)

    if session:
        events = [ev.to_dict() for ev in session.get_events()]
        network_sinks = [s.to_dict() for s in getattr(session, "network_sinks", [])]
        dropped_artifacts = [
            art.to_dict() if hasattr(art, "to_dict") else art
            for art in getattr(session, "dropped_artifacts", {}).values()
        ]
        sample_name = getattr(session, "sample_name", "") or ""
    else:
        try:
            from ..db.vault import ThreatVault
            entry = ThreatVault.get_instance().get_entry(session_id, include_bundle=True)
            if entry:
                bundle = entry.full_bundle or {}
                events = bundle.get("events") or []
                network_sinks = bundle.get("network_sinks") or []
                dropped_artifacts = bundle.get("dropped_artifacts") or []
                sample_name = entry.sample_name or bundle.get("sample_name") or ""
        except Exception:
            pass
        if not events and (session_dir / "report.json").exists():
            try:
                rj = json.loads((session_dir / "report.json").read_text(encoding="utf-8"))
                network_sinks = network_sinks or rj.get("network_sinks") or []
                dropped_artifacts = dropped_artifacts or rj.get("dropped_artifacts") or []
                sample_name = sample_name or (rj.get("sample") or {}).get("name", "")
            except Exception:
                pass

    return session_dir, events, network_sinks, dropped_artifacts, sample_name


@router.get("/{session_id}/rules/synthesized")
async def get_synthesized_rules(session_id: str) -> dict[str, Any]:
    """Retrieve auto-synthesized Sigma YAML, YARA, and Suricata detection rules benchmarked against benign corpus."""
    from ..analysis.rule_synthesizer import RuleSynthesizer
    from ..analysis.volatility_engine import VolatilityEngine
    from ..hypervisor.memory_dump import list_memory_dumps

    manager = get_manager()
    session_dir, events, network_sinks, dropped_artifacts, sample_name = _load_synthesis_telemetry(session_id, manager)

    vol_result = None
    existing_dumps = list_memory_dumps(session_dir)
    if existing_dumps:
        try:
            engine = VolatilityEngine()
            vol_result = engine.analyze_dump(existing_dumps[-1]["path"])
        except Exception as exc:
            logger.warning("Volatility scan during rule synthesis skipped: %s", exc)

    synthesizer = RuleSynthesizer()
    report = synthesizer.synthesize_from_session(
        session_id=session_id,
        events=events,
        volatility_result=vol_result,
        network_sinks=network_sinks,
        dropped_artifacts=dropped_artifacts,
        sample_name=sample_name,
    )
    return report.to_dict()


class RuleBenchmarkRequest(BaseModel):
    rules: list[dict[str, Any]] | None = None


@router.post("/{session_id}/rules/benchmark")
async def benchmark_session_rules(
    session_id: str,
    payload: RuleBenchmarkRequest = Body(default_factory=RuleBenchmarkRequest),
) -> dict[str, Any]:
    """Run live yara-python & Sigma YAML false-positive benchmarking against benign corpora."""
    from ..analysis.benign_benchmark import BenignBenchmarkSuite
    from ..analysis.rule_synthesizer import RuleSynthesizer
    from ..analysis.volatility_engine import VolatilityEngine
    from ..hypervisor.memory_dump import list_memory_dumps

    manager = get_manager()
    session_dir, events, network_sinks, dropped_artifacts, sample_name = _load_synthesis_telemetry(session_id, manager)

    synthesizer = RuleSynthesizer()
    suite = BenignBenchmarkSuite()

    if payload.rules:
        evaluated_rules: list[dict[str, Any]] = []
        for idx, item in enumerate(payload.rules):
            if not isinstance(item, dict):
                continue
            rtype = str(item.get("rule_type") or "yara").lower()
            content = str(item.get("content") or "")
            title = str(item.get("title") or f"Custom {rtype.upper()} Rule #{idx + 1}")
            ev = synthesizer.evaluate_rule_against_corpus(content, rtype)
            evaluated_rules.append({
                "id": str(item.get("id") or f"bench_{idx}"),
                "rule_type": rtype,
                "title": title,
                "content": content,
                "fp_rate": ev["fp_rate"],
                "is_validated": ev["is_validated"],
                "compiled": ev["compiled"],
                "compile_error": ev["compile_error"],
                "matched_samples": ev["matched_samples"],
                "matched_indicators": list(item.get("matched_indicators") or []),
                "mitre_technique": item.get("mitre_technique"),
            })
        suite_res = suite.run_benchmark(extra_rules=evaluated_rules)
        compiled_cnt = sum(1 for r in evaluated_rules if r["compiled"])
        validated_cnt = sum(1 for r in evaluated_rules if r["is_validated"])
        summary = {
            "total_rules": len(evaluated_rules),
            "compiled_rules": compiled_cnt,
            "invalid_rules": len(evaluated_rules) - compiled_cnt,
            "validated_rules": validated_cnt,
            "validation_pass_rate": round(validated_cnt / max(1, len(evaluated_rules)) * 100, 1),
            "corpus_size": suite_res.total_samples_evaluated,
            "threshold_max_fp": 0.02,
        }
        return {
            "session_id": session_id,
            "generated_at": time.time(),
            "rules": evaluated_rules,
            "validation_summary": summary,
            "benchmark_summary": summary,
            "benign_suite": suite_res.to_dict(),
        }

    vol_result = None
    existing_dumps = list_memory_dumps(session_dir)
    if existing_dumps:
        try:
            vol_result = VolatilityEngine().analyze_dump(existing_dumps[-1]["path"])
        except Exception as exc:
            logger.warning("Volatility scan during rule benchmark skipped: %s", exc)

    report = synthesizer.synthesize_from_session(
        session_id=session_id,
        events=events,
        volatility_result=vol_result,
        network_sinks=network_sinks,
        dropped_artifacts=dropped_artifacts,
        sample_name=sample_name,
    )
    report_dict = report.to_dict()
    suite_res = suite.run_benchmark(extra_rules=report_dict["rules"])
    report_dict["benign_suite"] = suite_res.to_dict()
    return report_dict


class SynthesizeYaraRequest(BaseModel):
    rule_name: str | None = None
    include_hashes: bool = True
    include_strings: bool = True
    include_mutexes: bool = True
    include_c2: bool = True


@router.post("/{session_id}/synthesize_yara")
async def synthesize_session_yara(
    session_id: str,
    body: SynthesizeYaraRequest | None = None,
    rule_name: str | None = Query(default=None),
    include_hashes: bool = Query(default=True),
    include_strings: bool = Query(default=True),
    include_mutexes: bool = Query(default=True),
    include_c2: bool = Query(default=True),
) -> dict[str, Any]:
    """Synthesize a production-grade, syntactically verified YARA rule from live session telemetry and artifacts."""
    import hashlib
    from ..analysis.rule_synthesizer import RuleSynthesizer

    manager = get_manager()
    session = manager.get_session(session_id)
    entry = None

    if not session:
        try:
            from ..db.vault import ThreatVault
            entry = ThreatVault.get_instance().get_entry(session_id)
        except Exception:
            pass
        if not entry:
            raise HTTPException(status_code=404, detail=f"Session {session_id} not found")

    # Resolve effective parameters (body takes precedence if provided)
    eff_rule_name = body.rule_name if (body and body.rule_name is not None) else rule_name
    eff_hashes = body.include_hashes if (body and body.include_hashes is not None) else include_hashes
    eff_strings = body.include_strings if (body and body.include_strings is not None) else include_strings
    eff_mutexes = body.include_mutexes if (body and body.include_mutexes is not None) else include_mutexes
    eff_c2 = body.include_c2 if (body and body.include_c2 is not None) else include_c2

    # 1. Sample name and hashes
    sample_name = getattr(session, "sample_name", None) or (entry.sample_name if entry else None) or "sample.bin"
    hashes: dict[str, str] = {}

    if session and getattr(session, "preflight_report", None) and session.preflight_report.get("hashes"):
        hashes.update(session.preflight_report["hashes"])
    elif entry and getattr(entry, "hashes", None):
        hashes.update(entry.hashes)

    if session and getattr(session, "sample_bytes", None):
        raw_b = session.sample_bytes
        if "sha256" not in hashes:
            hashes["sha256"] = hashlib.sha256(raw_b).hexdigest()
        if "md5" not in hashes:
            hashes["md5"] = hashlib.md5(raw_b, usedforsecurity=False).hexdigest()

    if session and getattr(session, "static_result", None):
        sr = session.static_result
        if getattr(sr, "imphash", None) and "imphash" not in hashes:
            hashes["imphash"] = sr.imphash
        if getattr(sr, "file_hash", None) and "sha256" not in hashes:
            hashes["sha256"] = sr.file_hash

    # 2. Extracted strings
    harvested_strings: list[str] = []
    if session and getattr(session, "preflight_report", None):
        pr = session.preflight_report
        for obs in pr.get("obfuscated_strings", []):
            if isinstance(obs, dict):
                val = obs.get("decoded_string") or obs.get("string") or obs.get("value")
                if val and isinstance(val, str) and len(val.strip()) >= 4:
                    harvested_strings.append(val.strip())
        ss = pr.get("strings_summary", {})
        for kw in ss.get("suspicious_keywords", []):
            if isinstance(kw, str) and len(kw.strip()) >= 4:
                harvested_strings.append(kw.strip())

    if session and getattr(session, "static_result", None):
        sr = session.static_result
        for s in getattr(sr, "suspicious_strings", []) or []:
            if isinstance(s, str) and len(s.strip()) >= 4:
                harvested_strings.append(s.strip())

    # 3. Dynamic events (mutexes, C2 sockets, network endpoints)
    events = []
    if session:
        events = session.get_events()
    elif entry and getattr(entry, "events", None):
        events = entry.events

    harvested_mutexes: list[str] = []
    harvested_c2: list[str] = []

    for ev in events:
        cat = getattr(ev, "category", "") or (ev.get("category", "") if isinstance(ev, dict) else "")
        act = getattr(ev, "action", "") or (ev.get("action", "") if isinstance(ev, dict) else "")
        tgt = getattr(ev, "target", None) or (ev.get("target") if isinstance(ev, dict) else None)

        tgt_path = getattr(tgt, "path", None) or (tgt.get("path") if isinstance(tgt, dict) else None)
        tgt_addr = getattr(tgt, "addr", None) or (tgt.get("addr") if isinstance(tgt, dict) else None)
        tgt_domain = getattr(tgt, "domain", None) or (tgt.get("domain") if isinstance(tgt, dict) else None)
        tgt_details = getattr(tgt, "details", {}) or (tgt.get("details", {}) if isinstance(tgt, dict) else {})

        # Mutex
        if cat in ("sync", "mutex") or "mutex" in str(act).lower():
            m_name = tgt_path or tgt_details.get("name")
            if m_name and str(m_name) not in harvested_mutexes:
                harvested_mutexes.append(str(m_name))
        elif tgt_path and "\\BaseNamedObjects\\" in str(tgt_path):
            m_name = str(tgt_path).split("\\BaseNamedObjects\\")[-1]
            if m_name and m_name not in harvested_mutexes:
                harvested_mutexes.append(m_name)

        # C2 & network sockets
        if cat == "network" or act in ("connect", "dns_query"):
            if tgt_domain and str(tgt_domain) not in ("localhost", "local") and not str(tgt_domain).endswith(".arpa"):
                if str(tgt_domain) not in harvested_c2:
                    harvested_c2.append(str(tgt_domain))
            if tgt_addr and str(tgt_addr) not in ("127.0.0.1", "0.0.0.0", "::1", "255.255.255.255"):
                if str(tgt_addr) not in harvested_c2:
                    harvested_c2.append(str(tgt_addr))

    # Static network IOCs from preflight
    if session and getattr(session, "preflight_report", None):
        ss = session.preflight_report.get("strings_summary", {})
        for ip in ss.get("ips", []):
            if ip not in ("127.0.0.1", "0.0.0.0") and ip not in harvested_c2:
                harvested_c2.append(ip)
        for url in ss.get("urls", []):
            if len(url) <= 120 and url not in harvested_c2:
                harvested_c2.append(url)

    # 4. Synthesize rule
    synthesizer = RuleSynthesizer()
    return synthesizer.synthesize_live_session_yara(
        session_id=session_id,
        sample_name=sample_name,
        hashes=hashes,
        strings=harvested_strings,
        mutexes=harvested_mutexes,
        c2_indicators=harvested_c2,
        rule_name=eff_rule_name,
        include_hashes=eff_hashes,
        include_strings=eff_strings,
        include_mutexes=eff_mutexes,
        include_c2=eff_c2,
    )



@router.get("/{session_id}/botnet/telemetry")
async def get_session_botnet_telemetry(session_id: str) -> dict[str, Any]:
    """Retrieve captured IoT botnet telemetry (brute-force credentials, CNC tasks, stage2 URLs)."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if session and hasattr(session, "_botnet_harness") and session._botnet_harness:
        report = session._botnet_harness.get_report()
        return report.to_dict()

    from ..network.botnet_harness import BotnetTelemetryReport

    rep = BotnetTelemetryReport(
        session_id=session_id,
        botnet_family="Mirai" if "mirai" in session_id.lower() else "Generic IoT Botnet",
        telnet_attempts=[],
        mirai_tasks=[],
        stage2_urls=[],
        captured_passwords=[],
        attack_targets=[],
        summary={"status": "idle", "total_telnet_attempts": 0, "total_attack_tasks": 0},
    )
    return rep.to_dict()


@router.post("/triage_elf")
async def triage_elf_session_alias(
    request: Request,
    file: UploadFile | None = File(None),
) -> dict[str, Any]:
    """Convenience alias for /api/v1/analysis/triage_elf."""
    from ..analysis.multiarch import parse_elf_architecture

    if file:
        content = await read_bounded_upload(file, label="ELF payload")
    else:
        content = await read_bounded_request_body(request, label="ELF payload")

    if not content:
        raise HTTPException(status_code=400, detail="Empty binary payload provided")

    arch_info = parse_elf_architecture(content)
    return arch_info.to_dict()


@router.get("/{session_id}/connect/rdp")
async def get_session_rdp_profile(session_id: str) -> Response:
    """Download .rdp profile for direct high-performance Remote Desktop Connection to Windows guests."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found or not active")

    rdp_port = getattr(session, "rdp_port", 0) or getattr(session.status, "rdp_port", 0)
    if not rdp_port:
        rdp_port = 33890 + getattr(session, "vnc_display", 0)

    rdp_content = (
        f"full address:s:127.0.0.1:{rdp_port}\r\n"
        f"username:s:Administrator\r\n"
        f"prompt for credentials:i:1\r\n"
        f"administrative session:i:1\r\n"
        f"screen mode id:i:2\r\n"
        f"use multimon:i:0\r\n"
        f"desktopwidth:i:1920\r\n"
        f"desktopheight:i:1080\r\n"
        f"session bpp:i:32\r\n"
        f"compression:i:1\r\n"
        f"keyboardhook:i:2\r\n"
        f"audiomode:i:0\r\n"
        f"redirectprinters:i:0\r\n"
        f"redirectcomports:i:0\r\n"
        f"redirectsmartcards:i:0\r\n"
        f"redirectclipboard:i:1\r\n"
        f"redirectposdevices:i:0\r\n"
        f"displayconnectionbar:i:1\r\n"
        f"autoreconnection enabled:i:1\r\n"
        f"authentication level:i:2\r\n"
        f"enablecredsspsupport:i:0\r\n"
        f"negotiate security layer:i:1\r\n"
        f"remoteapplicationmode:i:0\r\n"
    )
    return Response(
        content=rdp_content,
        media_type="application/x-rdp",
        headers={
            "Content-Disposition": f'attachment; filename="openware-{session_id}.rdp"',
            "Cache-Control": "no-cache",
        },
    )


@router.get("/{session_id}/connect/ssh")
async def get_session_ssh_info(session_id: str) -> dict[str, Any]:
    """Retrieve SSH direct connection command and port parameters for Linux guests."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found or not active")

    ssh_port = getattr(session, "ssh_port", 0) or getattr(session.status, "ssh_port", 0)
    if not ssh_port:
        ssh_port = 2200 + getattr(session, "vnc_display", 0)

    user = "root"
    return {
        "session_id": session_id,
        "host": "127.0.0.1",
        "port": ssh_port,
        "user": user,
        "password_hint": "malvim",
        "ssh_command": f"ssh -p {ssh_port} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null {user}@127.0.0.1",
        "state": getattr(session.status, "state", "running"),
        "is_running": getattr(session, "is_running", True),
    }


async def _probe_bridge_reachability(host: str, port: int, protocol: str) -> bool:
    """Probe a host-loopback guest portforwarding bridge without blocking the event loop."""
    if port <= 0:
        return False
    writer = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=1.0)
        if protocol == "ssh":
            try:
                banner = await asyncio.wait_for(reader.read(64), timeout=0.9)
            except TimeoutError:
                return False
            return banner.startswith(b"SSH-")
        # For RDP / other protocols wrapped by QEMU SLIRP: SLIRP closes immediately (EOF b"")
        # or resets if guest port 3389 isn't listening; timeout without EOF means listening.
        try:
            probe = await asyncio.wait_for(reader.read(32), timeout=0.3)
        except TimeoutError:
            return True
        return len(probe) > 0
    except (OSError, ConnectionError, TimeoutError):
        return False
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


@router.get("/{session_id}/connect/status")
async def get_session_connect_status(session_id: str) -> dict[str, Any]:
    """Probe direct SSH/RDP bridge reachability for the active guest session."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found or not active")

    os_profile = _normalize_os_profile(
        getattr(session, "os_profile", None)
        or getattr(session.status, "os_profile", None)
        or getattr(session.config, "os_profile", None)
    )
    is_win = "win" in os_profile
    protocol = "rdp" if is_win else "ssh"
    host = "127.0.0.1"
    if is_win:
        port = getattr(session, "rdp_port", 0) or getattr(session.status, "rdp_port", 0)
        if not port:
            port = 33890 + getattr(session, "vnc_display", 0)
        user = "Administrator"
    else:
        port = getattr(session, "ssh_port", 0) or getattr(session.status, "ssh_port", 0)
        if not port:
            port = 2200 + getattr(session, "vnc_display", 0)
        user = "root"

    reachable = await _probe_bridge_reachability(host, int(port), protocol)
    return {
        "session_id": session_id,
        "os_profile": os_profile,
        "protocol": protocol,
        "host": host,
        "port": int(port),
        "user": user,
        "password_hint": "malvim",
        "reachable": reachable,
        "state": str(getattr(session.status, "state", "running")),
    }


# ---------------------------------------------------------------------------
# Phase P4: Honey-Vault, Evasion Radar & 400ms COW Micro-Checkpoints
# ---------------------------------------------------------------------------


class CreateCheckpointRequest(BaseModel):
    name: str | None = None
    tag: str | None = None


class RevertCheckpointRequest(BaseModel):
    checkpoint_id: str | None = None
    tag: str | None = None


class HoneyVaultBreachInput(BaseModel):
    pid: int = 1337
    process_name: str = "mimikatz.exe"
    target_file: str = "AppData/Roaming/.aws/credentials"
    decoy_type: str = "aws_credentials"


class EvasionTrickInput(BaseModel):
    trick_id: str
    pid: int = 0
    process_name: str = ""
    details: dict[str, Any] | None = None


@router.post("/{session_id}/checkpoint")
async def create_checkpoint_p4(
    session_id: str,
    body: CreateCheckpointRequest | None = Body(default=None),
) -> dict[str, Any]:
    """Create a live COW micro-checkpoint of the guest VM state."""
    session = _require_live_session(session_id)
    t0 = time.perf_counter()
    tag = (body.name if body and body.name else (body.tag if body and body.tag else None)) or f"snap_{len(session.checkpoints) + 1}"
    try:
        checkpoints = await session.save_checkpoint(tag=tag)
        t1 = time.perf_counter()
        elapsed_ms = round((t1 - t0) * 1000, 2)
        return {
            "status": "created",
            "session_id": session_id,
            "tag": checkpoints[-1]["tag"] if checkpoints else tag,
            "elapsed_ms": elapsed_ms,
            "checkpoints": checkpoints,
        }
    except HypervisorError as err:
        code = 503 if "unavailable" in str(err).lower() else 409
        raise HTTPException(status_code=code, detail=str(err)) from err


@router.post("/{session_id}/revert")
async def revert_checkpoint_p4(
    session_id: str,
    body: RevertCheckpointRequest | None = Body(default=None),
) -> dict[str, Any]:
    """Revert guest VM state to a saved snapshot in <500ms."""
    session = _require_live_session(session_id)
    t0 = time.perf_counter()
    tag = None
    if body:
        tag = body.checkpoint_id or body.tag
    if not tag and session.checkpoints:
        tag = session.checkpoints[-1]["tag"]
    try:
        result = await session.revert_checkpoint(tag=tag or "snap_1")
        t1 = time.perf_counter()
        elapsed_ms = round((t1 - t0) * 1000, 2)
        return {
            "status": "reverted",
            "session_id": session_id,
            "elapsed_ms": elapsed_ms,
            **result,
        }
    except HypervisorError as err:
        code = 503 if "unavailable" in str(err).lower() else 409
        raise HTTPException(status_code=code, detail=str(err)) from err


@router.get("/{session_id}/checkpoints")
async def get_checkpoints_p4(session_id: str) -> dict[str, Any]:
    """Retrieve all saved micro-checkpoints for this session."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        # Check vault entry if historical
        try:
            from ..db.vault import ThreatVault
            entry = ThreatVault.get_instance().get_entry(session_id)
            if entry:
                cps = getattr(entry, "checkpoints", None)
                if not cps and isinstance(entry.full_bundle, dict):
                    cps = entry.full_bundle.get("checkpoints")
                if cps:
                    return {"session_id": session_id, "checkpoints": cps, "count": len(cps)}
        except Exception:
            pass
        return {"session_id": session_id, "checkpoints": [], "count": 0}
    return {
        "session_id": session_id,
        "checkpoints": list(session.checkpoints),
        "count": len(session.checkpoints),
    }


@router.get("/{session_id}/honey_vault")
async def get_honey_vault_status(session_id: str) -> dict[str, Any]:
    """Retrieve Honey-Vault breach detections and active canary decoys."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        try:
            from ..analysis.honey_vault import HoneyVaultManager
            from ..db.vault import ThreatVault
            from ..telemetry.models import GuestEvent

            entry = ThreatVault.get_instance().get_entry(session_id, include_bundle=True)
            if entry:
                bundle = entry.full_bundle or {}
                archived_hv = bundle.get("honey_vault")
                if isinstance(archived_hv, dict) and archived_hv.get("breached"):
                    return {
                        **archived_hv,
                        "session_id": session_id,
                        "status": "archived",
                    }
                hv_mgr = HoneyVaultManager(session_id=session_id)
                for ev_raw in (bundle.get("events") or []):
                    try:
                        hv_mgr.process_event(GuestEvent.from_dict(ev_raw) if isinstance(ev_raw, dict) else ev_raw)
                    except Exception:
                        pass
                summary = hv_mgr.get_summary()
                summary["status"] = "archived"
                return summary
        except Exception:
            pass
        raise HTTPException(status_code=404, detail="Session not found")
    if not hasattr(session, "honey_vault") or not session.honey_vault:
        from ..analysis.honey_vault import HoneyVaultManager
        session.honey_vault = HoneyVaultManager(session_id=session_id)
    return session.honey_vault.get_summary()


@router.post("/{session_id}/honey_vault/breach")
async def trigger_honey_vault_breach(
    session_id: str,
    payload: HoneyVaultBreachInput,
) -> dict[str, Any]:
    """Trigger or report an unauthorized access breach against a Honey-Vault decoy secret."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    if not hasattr(session, "honey_vault") or not session.honey_vault:
        from ..analysis.honey_vault import HoneyVaultManager
        session.honey_vault = HoneyVaultManager(session_id=session_id)

    breach = session.honey_vault.record_manual_breach(
        pid=payload.pid,
        process_name=payload.process_name,
        target_file=payload.target_file,
        decoy_type=payload.decoy_type,
    )
    session.status.verdict_score = 100
    session.status.verdict = "MALICIOUS"
    logger.warning("Recorded Honey-Vault canary breach for session %s: %s", session_id, breach.decoy_name)
    return {
        "status": "breach_recorded",
        "breach": breach.model_dump(),
        "summary": session.honey_vault.get_summary(),
    }


@router.get("/{session_id}/evasion_radar")
async def get_evasion_radar_status(session_id: str) -> dict[str, Any]:
    """Retrieve anti-analysis evasion attempts detected and hypervisor countermeasures applied."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        try:
            from ..db.vault import ThreatVault
            entry = ThreatVault.get_instance().get_entry(session_id)
            if entry:
                card = {}
                if isinstance(entry.full_bundle, dict):
                    card = entry.full_bundle.get("verdict", {}).get("evasionScorecard", {})
                return {
                    "session_id": session_id,
                    "tricks_detected": [],
                    "resistance_score": card.get("resistance_score", 100),
                    "mitigations_applied": card.get("cloaking_features", []),
                    "status": "archived",
                }
        except Exception:
            pass
        raise HTTPException(status_code=404, detail="Session not found")
    if not hasattr(session, "evasion_radar") or not session.evasion_radar:
        from ..analysis.evasion_radar import EvasionRadar
        session.evasion_radar = EvasionRadar(session_id=session_id)
    return session.evasion_radar.get_summary()


@router.post("/{session_id}/evasion_radar/trick")
async def trigger_evasion_trick(
    session_id: str,
    payload: EvasionTrickInput,
) -> dict[str, Any]:
    """Record an anti-analysis evasion attempt and confirm hypervisor countermeasure."""
    manager = get_manager()
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    if not hasattr(session, "evasion_radar") or not session.evasion_radar:
        from ..analysis.evasion_radar import EvasionRadar
        session.evasion_radar = EvasionRadar(session_id=session_id)

    trick = session.evasion_radar.record_trick(
        trick_id=payload.trick_id,
        pid=payload.pid,
        process_name=payload.process_name,
        details=payload.details,
    )
    logger.info("Recorded anti-analysis evasion trick in session %s: %s", session_id, trick.name)
    return {
        "status": "trick_recorded",
        "trick": trick.model_dump(),
        "summary": session.evasion_radar.get_summary(),
    }


@ws_router.websocket("/{session_id}/vnc")
async def proxy_session_vnc_websocket(
    websocket: WebSocket,
    session_id: str,
) -> None:
    """Authenticated bidirectional WebSocket proxy to internal guest QEMU RFB WS."""
    import contextlib
    import websockets

    user = await authenticate_websocket(websocket)
    if not user or not user.is_analyst:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Authentication required")
        return

    manager = get_manager()
    session = manager.get_session(session_id)
    ws_port = int(getattr(session, "ws_port", 0) or 0) if session is not None else 0
    if (
        not session
        or getattr(getattr(session.status, "state", None), "is_terminal", False)
        or ws_port <= 0
    ):
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Active VNC session unavailable")
        return

    raw_protos = websocket.headers.get("sec-websocket-protocol", "")
    client_protos = [p.strip() for p in raw_protos.split(",") if p.strip()]
    subprotocols = ["binary"] if "binary" in client_protos else None
    upstream_url = f"ws://127.0.0.1:{ws_port}"

    upstream = None
    last_err: Exception | None = None
    for _ in range(4):
        try:
            upstream = await websockets.connect(
                upstream_url,
                subprotocols=subprotocols,
                open_timeout=5.0,
                max_size=None,
            )
            break
        except (OSError, asyncio.TimeoutError) as exc:
            last_err = exc
            await asyncio.sleep(0.25)
        except Exception as exc:
            last_err = exc
            break

    if upstream is None:
        logger.debug("VNC upstream connect failed for %s (%s): %s", session_id, upstream_url, last_err)
        await websocket.close(code=1011, reason="Upstream VNC server unavailable")
        return

    negotiated_subproto = getattr(upstream, "subprotocol", None) or ("binary" if "binary" in client_protos else None)
    await websocket.accept(subprotocol=negotiated_subproto)

    async def _relay_client_to_upstream() -> None:
        try:
            while True:
                msg = await websocket.receive()
                if msg.get("type") == "websocket.disconnect":
                    break
                if msg.get("bytes") is not None:
                    await upstream.send(msg["bytes"])
                elif msg.get("text") is not None:
                    await upstream.send(msg["text"])
        except WebSocketDisconnect:
            pass

    async def _relay_upstream_to_client() -> None:
        async for payload in upstream:
            if isinstance(payload, (bytes, bytearray)):
                await websocket.send_bytes(bytes(payload))
            else:
                await websocket.send_text(str(payload))

    try:
        task_c2u = asyncio.create_task(_relay_client_to_upstream())
        task_u2c = asyncio.create_task(_relay_upstream_to_client())
        done, pending = await asyncio.wait(
            [task_c2u, task_u2c],
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
        for task in (*done, *pending):
            with contextlib.suppress(BaseException):
                await task
    except Exception as exc:
        logger.debug("VNC WS proxy closed for %s: %s", session_id, exc)
    finally:
        with contextlib.suppress(Exception):
            await upstream.close()
        with contextlib.suppress(Exception):
            await websocket.close()









