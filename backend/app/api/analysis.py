"""MalVim Phase 19 Complex Threat Analysis API Endpoints.

Dedicated REST endpoints for on-demand static forensic analysis of:
- Email files (.eml, .msg)
- Phishing landing pages, Quishing QR lures & HTML smuggling
- Encrypted archives & disk containers (.zip, .7z, .rar, .tar, .iso, .vhd)
- MS-SHLLINK shortcuts (.lnk)
- Weaponized documents (.docx, .docm, .pdf, .rtf, .hta, .js, .vbs)
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile, status
from pydantic import BaseModel

from ..analysis.archive_extractor import (
    ArchiveExtractor,
    ArchiveInspectionResult,
    inspect_archive,
)
from ..analysis.document_triager import triage_document
from ..analysis.email_parser import parse_email_bytes
from ..analysis.lnk_parser import parse_lnk_bytes
from ..analysis.phishing import compute_favicon_hashes, scan_landing_page

logger = logging.getLogger("malvim.api.analysis")

router = APIRouter(prefix="/analysis", tags=["Complex Analysis"])


class PhishingScanRequest(BaseModel):
    html_content: str
    target_url: str = ""
    headers_text: str = ""
    favicon_b64: str = ""


@router.post("/email", status_code=status.HTTP_200_OK)
async def analyze_email_endpoint(
    request: Request,
    file: UploadFile | None = File(None),
) -> dict[str, Any]:
    """Parse and triage RFC 822 / MIME (.eml) or Outlook (.msg) email files."""
    if file:
        content = await file.read()
        filename = file.filename or "sample.eml"
    else:
        content = await request.body()
        filename = request.headers.get("x-filename", "sample.eml")

    if not content:
        raise HTTPException(status_code=400, detail="Empty email payload provided")

    try:
        res = parse_email_bytes(content, filename=filename)
        return res.to_dict()
    except Exception as exc:
        logger.warning("Email parsing error: %s", exc)
        raise HTTPException(status_code=500, detail=f"Failed to parse email: {exc}")


@router.post("/phishing/scan", status_code=status.HTTP_200_OK)
async def scan_phishing_endpoint(
    request: Request,
) -> dict[str, Any]:
    """Scan HTML landing page for phishing forms, redirect chains, HTML smuggling, and QR codes."""
    import base64
    import json

    html_content = ""
    t_url = ""
    h_text = ""
    fav_bytes = None

    content_type = request.headers.get("content-type", "").lower()

    if "application/json" in content_type:
        try:
            data = await request.json()
            html_content = data.get("html_content", "")
            t_url = data.get("target_url", "")
            h_text = data.get("headers_text", "")
            fav_b64 = data.get("favicon_b64", "")
            if fav_b64:
                try:
                    fav_bytes = base64.b64decode(fav_b64)
                except Exception:
                    pass
        except Exception:
            pass
    elif "multipart/form-data" in content_type or "application/x-www-form-urlencoded" in content_type:
        form = await request.form()
        t_url = str(form.get("target_url", ""))
        h_text = str(form.get("headers_text", ""))
        file_obj = form.get("file")
        if file_obj and hasattr(file_obj, "read"):
            f_bytes = await file_obj.read()
            html_content = f_bytes.decode("utf-8", errors="replace")
        else:
            html_content = str(form.get("html_content", ""))
    else:
        body = await request.body()
        body_str = body.decode("utf-8", errors="replace").strip()
        if body_str.startswith("{") and body_str.endswith("}"):
            try:
                data = json.loads(body_str)
                html_content = data.get("html_content", "")
                t_url = data.get("target_url", "")
                h_text = data.get("headers_text", "")
            except Exception:
                html_content = body_str
        else:
            html_content = body_str
        t_url = t_url or request.headers.get("x-target-url", "")
        h_text = h_text or request.headers.get("x-headers-text", "")

    if not html_content:
        raise HTTPException(status_code=400, detail="Empty HTML content provided for phishing scan")

    try:
        res = scan_landing_page(
            html_content,
            headers_text=h_text,
            target_url=t_url,
            favicon_bytes=fav_bytes,
        )
        return res.to_dict()
    except Exception as exc:
        logger.warning("Phishing scanning error: %s", exc)
        raise HTTPException(status_code=500, detail=f"Phishing analysis failed: {exc}")


@router.post("/archive/unpack", status_code=status.HTTP_200_OK)
async def unpack_archive_endpoint(
    request: Request,
    file: UploadFile | None = File(None),
    passwords: str = Form(""),
) -> dict[str, Any]:
    """Unpack archive (.zip, .7z, .rar, .tar, .cab) or container (.iso, .vhd) with password brute-forcing."""
    if file:
        content = await file.read()
        filename = file.filename or "sample.zip"
    else:
        content = await request.body()
        filename = request.headers.get("x-filename", "sample.zip")
        passwords = request.headers.get("x-passwords", passwords)

    if not content:
        raise HTTPException(status_code=400, detail="Empty archive payload provided")

    extra_pwds = [p.strip() for p in passwords.split(",") if p.strip()] if passwords else []

    try:
        res = ArchiveExtractor.unpack(content, filename=filename, extra_passwords=extra_pwds)
        return res.to_dict()
    except Exception as exc:
        logger.warning("Archive unpacking error: %s", exc)
        raise HTTPException(status_code=500, detail=f"Archive extraction failed: {exc}")


@router.post("/inspect_archive", status_code=status.HTTP_200_OK)
async def inspect_archive_endpoint(
    request: Request,
    file: UploadFile | None = File(None),
    password: str = Form("infected"),
) -> dict[str, Any]:
    """Pre-flight inspection of archive contents, encryption status, and payload candidate."""
    if file:
        content = await file.read()
        filename = file.filename or "sample.zip"
    else:
        content = await request.body()
        filename = request.headers.get("x-filename", "sample.zip")
        password = request.headers.get("x-password", password)

    if not content:
        raise HTTPException(status_code=400, detail="Empty archive payload provided")

    try:
        res = inspect_archive(content, filename=filename, password=password)
        return res.to_dict()
    except ValueError as val_err:
        raise HTTPException(status_code=400, detail=str(val_err))
    except Exception as exc:
        logger.warning("Archive inspection error: %s", exc)
        raise HTTPException(status_code=500, detail=f"Archive inspection failed: {exc}")


@router.post("/lnk", status_code=status.HTTP_200_OK)
async def analyze_lnk_endpoint(
    request: Request,
    file: UploadFile | None = File(None),
) -> dict[str, Any]:
    """Parse MS-SHLLINK Windows shortcut (.lnk) binary file."""
    if file:
        content = await file.read()
    else:
        content = await request.body()

    if not content:
        raise HTTPException(status_code=400, detail="Empty LNK payload provided")

    try:
        res = parse_lnk_bytes(content)
        return res.to_dict()
    except ValueError as val_err:
        raise HTTPException(status_code=400, detail=str(val_err))
    except Exception as exc:
        logger.warning("LNK parsing error: %s", exc)
        raise HTTPException(status_code=500, detail=f"LNK parsing failed: {exc}")


@router.post("/document", status_code=status.HTTP_200_OK)
async def analyze_document_endpoint(
    request: Request,
    file: UploadFile | None = File(None),
) -> dict[str, Any]:
    """Triage weaponized Office documents, RTF exploits, PDF triggers, or active scripts."""
    if file:
        content = await file.read()
        filename = file.filename or "sample.doc"
    else:
        content = await request.body()
        filename = request.headers.get("x-filename", "sample.doc")

    if not content:
        raise HTTPException(status_code=400, detail="Empty document payload provided")

    try:
        res = triage_document(content, filename=filename)
        return res.to_dict()
    except Exception as exc:
        logger.warning("Document triage error: %s", exc)
        raise HTTPException(status_code=500, detail=f"Document analysis failed: {exc}")


class DifferentialAnalysisRequest(BaseModel):
    session_a_id: str
    session_b_id: str


@router.post("/differential", status_code=status.HTTP_200_OK)
async def compare_sessions_differential(
    payload: DifferentialAnalysisRequest,
) -> dict[str, Any]:
    """Execute side-by-side behavioral matrix diff and evasion analysis between two sessions."""
    from ..analysis.differential import DifferentialAnalyzer
    try:
        rep = DifferentialAnalyzer.compare_sessions(payload.session_a_id, payload.session_b_id)
        return rep.to_dict()
    except Exception as exc:
        logger.exception("Differential analysis error: %s", exc)
        raise HTTPException(status_code=500, detail=f"Differential analysis failed: {exc}")


purple_router = APIRouter(prefix="/purple_team", tags=["Purple Team"])


@purple_router.get("/catalog", status_code=status.HTTP_200_OK)
@router.get("/purple_team/catalog", status_code=status.HTTP_200_OK)
async def get_purple_team_catalog() -> list[dict[str, Any]]:
    """Return the complete catalog of Atomic Red Team MITRE ATT&CK benchmark techniques."""
    from ..analysis.purple_team import PurpleTeamRunner
    runner = PurpleTeamRunner()
    return [t.to_dict() for t in runner.get_catalog()]


class PurpleTeamBenchmarkRequest(BaseModel):
    session_id: str
    executed_techniques: list[str] | None = None


@purple_router.post("/benchmark", status_code=status.HTTP_200_OK)
@router.post("/purple_team/benchmark", status_code=status.HTTP_200_OK)
async def run_purple_team_benchmark(payload: PurpleTeamBenchmarkRequest) -> dict[str, Any]:
    """Execute or evaluate purple-team adversarial benchmark for a session."""
    from ..analysis.purple_team import PurpleTeamRunner
    from .sessions import get_manager

    manager = get_manager()
    session = manager.get_session(payload.session_id)
    events: list[dict[str, Any]] = []

    if session:
        events = [ev.to_dict() for ev in session.get_events()]
    else:
        try:
            from ..db.vault import ThreatVault
            entry = ThreatVault.get_instance().get_entry(payload.session_id)
            if entry and entry.events:
                events = entry.events
        except Exception:
            pass

    runner = PurpleTeamRunner()
    report = runner.run_benchmark(
        session_id=payload.session_id,
        events=events,
        executed_techniques=payload.executed_techniques,
    )
    return report.to_dict()


botnet_router = APIRouter(prefix="/botnet", tags=["IoT Botnet"])


@botnet_router.get("/dictionary", status_code=status.HTTP_200_OK)
@router.get("/botnet/dictionary", status_code=status.HTTP_200_OK)
async def get_botnet_credential_dictionary() -> dict[str, Any]:
    """Return top 25 default Mirai & Gafgyt IoT credential dictionary entries."""
    from ..network.botnet_harness import MIRAI_DEFAULT_CREDENTIALS

    return {
        "count": len(MIRAI_DEFAULT_CREDENTIALS),
        "total_credentials": len(MIRAI_DEFAULT_CREDENTIALS),
        "dictionary": [
            {"rank": idx + 1, "username": u, "password": p}
            for idx, (u, p) in enumerate(MIRAI_DEFAULT_CREDENTIALS)
        ],
    }


@router.post("/triage_elf", status_code=status.HTTP_200_OK)
async def triage_elf_endpoint(
    request: Request,
    file: UploadFile | None = File(None),
) -> dict[str, Any]:
    """Parse ELF headers and return detected machine, bitness, endianness, and QEMU recommendations."""
    from ..analysis.multiarch import parse_elf_architecture

    if file:
        content = await file.read()
    else:
        content = await request.body()

    if not content:
        raise HTTPException(status_code=400, detail="Empty binary payload provided")

    arch_info = parse_elf_architecture(content)
    return arch_info.to_dict()



