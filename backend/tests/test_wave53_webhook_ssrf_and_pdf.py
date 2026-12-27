"""Wave 53 unit, security & PDF dossier tests:
- Track 1: Webhook SSRF validation, follow_redirects=False, hostname-only logging & AuditLogger attribution
- Track 2: Cache-fresh PDF dossier regeneration on note/report updates, ThreatVault note hydration,
           Honey-Vault breaches, Ransomware alerts, normalized IOCs & MITRE mapping in HTML + ReportLab PDFs
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import time
import zlib
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.sessions import get_manager
from app.core.config import settings
from app.db.audit import AuditLogger
from app.db.vault import ThreatVault
from app.integrations.webhooks import WebhookDispatcher
from app.main import app
from app.reporting.pdf_generator import _generate_reportlab_pdf, generate_session_pdf


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch):
    """Isolate ThreatVault, AuditLogger, and SessionManager dirs per test."""
    old_vault = ThreatVault._instance
    old_audit = AuditLogger._instance
    db_path = tmp_path / "vault_w53.db"
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)

    old_vault_db_path = settings.VAULT_DB_PATH
    monkeypatch.setenv("MALVIM_VAULT_DB_PATH", str(db_path))
    object.__setattr__(settings, "VAULT_DB_PATH", db_path)
    ThreatVault._instance = ThreatVault(db_path=db_path)
    AuditLogger._instance = AuditLogger(db_path=db_path)
    manager = get_manager()
    old_sessions_dir = manager._sessions_dir
    old_cfg_sessions_dir = settings.SESSIONS_DIR
    manager._sessions_dir = sessions_dir
    object.__setattr__(settings, "SESSIONS_DIR", sessions_dir)

    try:
        yield ThreatVault._instance, AuditLogger._instance, manager, sessions_dir
    finally:
        manager._sessions_dir = old_sessions_dir
        object.__setattr__(settings, "SESSIONS_DIR", old_cfg_sessions_dir)
        object.__setattr__(settings, "VAULT_DB_PATH", old_vault_db_path)
        ThreatVault._instance = old_vault
        AuditLogger._instance = old_audit


def _extract_pdf_text(pdf_bytes: bytes) -> str:
    """Extract readable PDF text using pdftotext when installed, else decode ReportLab/Flate PDF streams."""
    if shutil.which("pdftotext"):
        res = subprocess.run(
            ["pdftotext", "-", "-"],
            input=pdf_bytes,
            capture_output=True,
            check=True,
        )
        return res.stdout.decode("utf-8", errors="replace")

    decoded_chunks: list[str] = []
    for raw_stream in re.findall(rb"stream[\r\n]+(.*?)endstream", pdf_bytes, re.S):
        payload = raw_stream.strip(b"\r\n")
        candidates = [payload]

        a85_cand = raw_stream.strip(b" \t\r\n")
        if a85_cand.endswith(b"~>"):
            a85_cand = a85_cand[:-2]
        try:
            candidates.append(base64.a85decode(a85_cand, ignorechars=b" \t\r\n"))
        except Exception:
            pass

        for cand in list(candidates):
            try:
                decoded_chunks.append(zlib.decompress(cand).decode("latin-1", errors="replace"))
            except Exception:
                try:
                    decoded_chunks.append(cand.decode("latin-1", errors="replace"))
                except Exception:
                    pass

    stream_text = "\n".join(decoded_chunks)
    literal_strings = re.findall(r"\(([^()]*(?:\\.[^()]*)*)\)", stream_text)
    unescaped = [
        s.replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\")
        for s in literal_strings
    ]
    joined = "\n".join(unescaped) + "\n" + stream_text
    if any(marker in joined for marker in ("OPENWARE", "Session:", "VERDICT", "/root", "Wave 53", "Initial Vault Note")):
        return joined

    pytest.skip("pdftotext binary not installed and PDF uses compressed glyph font encoding")


@pytest.mark.asyncio
async def test_track1_webhook_ssrf_redirects_logging_and_audit(isolated_env, monkeypatch, caplog):
    """Webhooks block SSRF targets with 400, disable redirects, log hostnames only, and record AuditLogger attribution."""
    vault, audit, _, _ = isolated_env
    sess_id = "sess_w53_wh"
    entry = vault.archive_report_data(
        {
            "session_id": sess_id,
            "sample": {"name": "wh_sample.elf", "hashes": {"sha256": "12" * 32}},
            "verdict": {"verdict": "MALICIOUS", "score": 88},
            "events": [],
            "network_sinks": [],
        }
    )

    prev_allow = settings.ALLOW_PRIVATE_SIEM_TARGETS
    prev_auth = settings.AUTH_ENABLED
    prev_analyst = settings.ANALYST_API_KEY
    prev_bypass = os.environ.get("MALVIM_TEST_AUTH_BYPASS")

    object.__setattr__(settings, "ALLOW_PRIVATE_SIEM_TARGETS", False)
    object.__setattr__(settings, "AUTH_ENABLED", True)
    object.__setattr__(settings, "ANALYST_API_KEY", "w53-analyst-key")
    monkeypatch.setenv("MALVIM_TEST_AUTH_BYPASS", "0")
    monkeypatch.delenv("MALVIM_ALLOW_PRIVATE_SIEM_TARGETS", raising=False)

    client = TestClient(app)
    headers = {"X-API-Key": "w53-analyst-key"}

    try:
        # 1. Blocked URLs fail cleanly with ValueError when raise_on_invalid=True, False in async fire-and-forget
        blocked_urls = [
            "http://169.254.169.254/latest/meta-data",
            "http://127.0.0.1:8000/internal",
            "http://10.0.0.5:8080/hook",
            "http://localhost:9000/hook",
        ]
        for bad_url in blocked_urls:
            with pytest.raises(ValueError, match="Blocked SIEM destination"):
                await WebhookDispatcher.send_webhook(entry, webhook_url=bad_url, raise_on_invalid=True)

            ok_bg = await WebhookDispatcher.send_webhook(entry, webhook_url=bad_url, raise_on_invalid=False)
            assert ok_bg is False

            r_wh = client.post(
                f"/api/v1/vault/{sess_id}/webhook",
                headers=headers,
                json={"webhook_url": bad_url},
            )
            assert r_wh.status_code == 400, f"Expected 400 for {bad_url}, got {r_wh.status_code}"

        # 2. Unauthenticated /vault/{id}/webhook returns 401
        r_unauth = client.post(
            f"/api/v1/vault/{sess_id}/webhook",
            json={"webhook_url": "https://hooks.slack.com/services/T00/B00/SECRET_XYZ"},
        )
        assert r_unauth.status_code == 401

        # 3. DNS rebinding check
        with patch(
            "app.integrations.soar_forwarders.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))],
        ):
            r_rebind = client.post(
                f"/api/v1/vault/{sess_id}/webhook",
                headers=headers,
                json={"webhook_url": "https://rebind.evil.test/services/SECRET_TOKEN"},
            )
            assert r_rebind.status_code == 400

        # 4. Valid external webhook enforces follow_redirects=False and logs hostname only (never secret path)
        caplog.set_level(logging.INFO, logger="malvim.integrations.webhooks")
        fake_resp = httpx.Response(status_code=200, json={"ok": True})
        mock_async_client = MagicMock()
        mock_async_client.post = AsyncMock(return_value=fake_resp)
        mock_cm = MagicMock()
        mock_cm.__aenter__ = AsyncMock(return_value=mock_async_client)
        mock_cm.__aexit__ = AsyncMock(return_value=False)

        with patch("app.integrations.webhooks.httpx.AsyncClient", return_value=mock_cm) as async_cls:
            r_ok = client.post(
                f"/api/v1/vault/{sess_id}/webhook",
                headers=headers,
                json={"webhook_url": "https://hooks.slack.com/services/T00/B00/SUPER_SECRET_WEBHOOK_PATH"},
            )
            assert r_ok.status_code == 200, r_ok.text
            assert r_ok.json()["delivered"] is True
            assert async_cls.call_args.kwargs.get("follow_redirects") is False

        assert "hooks.slack.com" in caplog.text
        assert "SUPER_SECRET_WEBHOOK_PATH" not in caplog.text

        logs = audit.get_recent(limit=20)
        assert any(row["action"] == "trigger_vault_webhook" and row["user_id"] == "analyst_api_user" for row in logs)
        assert any(row["action"] == "trigger_vault_webhook_blocked" for row in logs)
        assert "SUPER_SECRET_WEBHOOK_PATH" not in json.dumps(logs)

        # 5. Explicit opt-in permits private targets cleanly
        object.__setattr__(settings, "ALLOW_PRIVATE_SIEM_TARGETS", True)
        with patch("app.integrations.webhooks.httpx.AsyncClient", return_value=mock_cm):
            r_opt = client.post(
                f"/api/v1/vault/{sess_id}/webhook",
                headers=headers,
                json={"webhook_url": "http://127.0.0.1:8000/internal-hook"},
            )
            assert r_opt.status_code == 200
    finally:
        object.__setattr__(settings, "ALLOW_PRIVATE_SIEM_TARGETS", prev_allow)
        object.__setattr__(settings, "AUTH_ENABLED", prev_auth)
        object.__setattr__(settings, "ANALYST_API_KEY", prev_analyst)
        if prev_bypass is None:
            os.environ.pop("MALVIM_TEST_AUTH_BYPASS", None)
        else:
            os.environ["MALVIM_TEST_AUTH_BYPASS"] = prev_bypass


def test_track2_pdf_cache_freshness_vault_notes_and_forensic_sections(isolated_env):
    """PDF dossiers auto-invalidate when notes/report change, hydrate Vault notes, and render Honey-Vault, Ransomware & IOCs."""
    vault, _, _, sessions_dir = isolated_env
    sess_id = "sess_w53_pdf_01"
    s_dir = sessions_dir / sess_id

    initial_note_title = "Initial Vault Note"
    report_payload = {
        "session_id": sess_id,
        "generated_at": "2026-12-25T04:00:00Z",
        "sample": {
            "name": "ransom_stealer.sh",
            "hashes": {"sha256": "aa" * 32, "md5": "bb" * 16},
            "size_bytes": 2048,
            "os_profile": "linux_alpine",
        },
        "verdict": {
            "verdict": "MALICIOUS",
            "score": 100,
            "confidence": 0.99,
            "detectedSignatures": ["Honey-Vault Credential Access", "Ransomware Canary Tampering"],
            "mitre_techniques": ["t1552.001", "t1486", "t1071.001"],
        },
        "iocs": {
            "ips": ["198.51.100.88", "127.0.0.1"],
            "domains": ["c2-pdf.evil.example"],
            "urls": ["http://c2-pdf.evil.example/gate.php"],
        },
        "network_sinks": [],
        "honey_vault": {
            "breached": True,
            "breaches": [
                {
                    "decoy_path": "/root/.aws/credentials",
                    "actor_pid": 2231,
                    "actor_exe": "/bin/cat",
                    "severity": "critical",
                }
            ],
        },
        "ransomware_alerts": [
            {
                "action": "ransomware_canary_tripped",
                "path": "/root/Documents/financials.xlsx.locked",
                "pid": 2235,
                "exe": "/tmp/crypt.sh",
                "reason": "Canary renamed with .locked extension",
            }
        ],
        "process_tree": [
            {"pid": 2230, "ppid": 1, "exe": "/bin/sh", "cmdline": "/bin/sh /tmp/ransom_stealer.sh", "severity": "malicious"}
        ],
        "dropped_artifacts": [
            {"name": "payload.bin", "path": "/tmp/payload.bin", "sha256": "cc" * 32, "size_bytes": 512, "threat_verdict": "malicious"}
        ],
        "notes": [
            {
                "id": "note_init",
                "session_id": sess_id,
                "created_at": "2026-12-25T04:01:00Z",
                "author": "vault_analyst",
                "title": initial_note_title,
                "content": "Vault-archived observation without disk notes.json",
                "severity": "high",
                "timestamp_anchor": "T+1.5s",
            }
        ],
        "events": [],
    }
    vault.archive_report_data(report_payload)

    # Pure-Python ReportLab fallback must render all new sections cleanly with XML escaping
    rl_bytes = _generate_reportlab_pdf(report_payload)
    assert rl_bytes.startswith(b"%PDF-")
    rl_text = _extract_pdf_text(rl_bytes)
    assert "/root/.aws/credentials" in rl_text
    assert "/root/Documents/financials.xlsx.locked" in rl_text
    assert "198.51.100.88" in rl_text
    assert "c2-pdf.evil.example" in rl_text
    assert initial_note_title in rl_text

    # 1. Request GET /report.pdf BEFORE any notes.json exists on disk -> hydrates Vault note + sections
    client = TestClient(app)
    r_pdf1 = client.get(f"/api/v1/sessions/{sess_id}/report.pdf")
    assert r_pdf1.status_code == 200
    pdf1_text = _extract_pdf_text(r_pdf1.content)
    assert "/root/.aws/credentials" in pdf1_text
    assert "/root/Documents/financials.xlsx.locked" in pdf1_text
    assert "198.51.100.88" in pdf1_text
    assert "c2-pdf.evil.example" in pdf1_text
    assert "T1552.001" in pdf1_text
    assert initial_note_title in pdf1_text

    # 2. Pin a brand-new note AFTER report.pdf was cached, then fetch /report.pdf WITHOUT ?force=true
    r_note = client.post(
        f"/api/v1/sessions/{sess_id}/notes",
        json={
            "title": "Wave 53 Fresh Pin Note",
            "content": "Confirmed AES ransomware loop and AWS canary exfiltration.",
            "severity": "critical",
            "keyframe_sec": 7.5,
        },
    )
    assert r_note.status_code == 200

    r_pdf2 = client.get(f"/api/v1/sessions/{sess_id}/report.pdf")
    assert r_pdf2.status_code == 200
    pdf2_text = _extract_pdf_text(r_pdf2.content)
    assert "Wave 53 Fresh Pin Note" in pdf2_text
    assert "Confirmed AES ransomware loop" in pdf2_text

    # 3. Even if notes.json & report.pdf are deleted and only Vault holds the new note, regeneration still picks it up
    if (s_dir / "notes.json").exists():
        (s_dir / "notes.json").unlink()
    if (s_dir / "report.pdf").exists():
        (s_dir / "report.pdf").unlink()
    regenerated_path = generate_session_pdf(s_dir, sess_id, report_data=None, force_regenerate=False)
    pdf3_text = _extract_pdf_text(regenerated_path.read_bytes())
    assert "Wave 53 Fresh Pin Note" in pdf3_text
