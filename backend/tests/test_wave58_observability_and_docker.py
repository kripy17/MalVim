"""Wave 58 tests: /ready probe, Prometheus /metrics exposition, Docker CI smoke build, and .dockerignore hygiene."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.db.vault import ThreatVault
from app.main import app

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


@pytest.fixture
def isolated_vault_and_sessions(tmp_path: Path, monkeypatch):
    old_vault = ThreatVault._instance
    old_vault_path = settings.VAULT_DB_PATH
    old_sessions = settings.SESSIONS_DIR

    db_path = tmp_path / "wave58_vault.db"
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("MALVIM_VAULT_DB_PATH", str(db_path))
    object.__setattr__(settings, "VAULT_DB_PATH", db_path)
    object.__setattr__(settings, "SESSIONS_DIR", sessions_dir)
    ThreatVault._instance = ThreatVault(db_path=db_path)

    try:
        yield ThreatVault._instance, sessions_dir
    finally:
        ThreatVault._instance = old_vault
        object.__setattr__(settings, "VAULT_DB_PATH", old_vault_path)
        object.__setattr__(settings, "SESSIONS_DIR", old_sessions)


def test_ready_probe_healthy_and_degraded(isolated_vault_and_sessions, monkeypatch) -> None:
    """GET /ready stays unauthenticated, returns 200 when healthy and 503 on failing DB/QEMU without leaking paths."""
    prev_auth = settings.AUTH_ENABLED
    object.__setattr__(settings, "AUTH_ENABLED", True)
    monkeypatch.setenv("MALVIM_TEST_AUTH_BYPASS", "0")

    client = TestClient(app)
    try:
        with patch("app.api.system.shutil.which", return_value="/usr/bin/qemu-system-x86_64"):
            r_ok = client.get("/ready")
            assert r_ok.status_code == 200
            body = r_ok.json()
            assert body["status"] == "ready"
            assert body["checks"] == {"vault_db": "ok", "sessions_dir": "ok", "qemu": "ok"}

        # Missing QEMU binary -> 503 with failing component name only
        with patch("app.api.system.shutil.which", return_value=None):
            r_qemu = client.get("/ready")
            assert r_qemu.status_code == 503
            qemu_body = r_qemu.json()
            assert qemu_body["status"] == "not_ready"
            assert "qemu" in qemu_body["failing"]
            assert str(settings.SESSIONS_DIR) not in r_qemu.text

        # Failing ThreatVault DB -> 503 without leaking filesystem path or exception details
        with patch("app.db.vault.ThreatVault.get_instance", side_effect=RuntimeError("/secret/path/vault.db")):
            with patch("app.api.system.shutil.which", return_value="/usr/bin/qemu-system-x86_64"):
                r_db = client.get("/ready")
                assert r_db.status_code == 503
                assert "vault_db" in r_db.json()["failing"]
                assert "/secret/path" not in r_db.text
    finally:
        object.__setattr__(settings, "AUTH_ENABLED", prev_auth)


def test_metrics_requires_auth_and_emits_prometheus_format(isolated_vault_and_sessions, monkeypatch) -> None:
    """GET /metrics enforces analyst RBAC when AUTH_ENABLED=true and exposes expected Prometheus gauges."""
    vault, _ = isolated_vault_and_sessions
    vault.archive_report_data(
        {
            "session_id": "sess_w58_metric",
            "sample": {"name": "m.sh", "hashes": {"sha256": "aa" * 32}},
            "verdict": {"verdict": "CLEAN", "score": 0},
            "events": [],
            "network_sinks": [],
        }
    )

    prev_auth = settings.AUTH_ENABLED
    prev_bypass = os.environ.get("MALVIM_TEST_AUTH_BYPASS")
    object.__setattr__(settings, "AUTH_ENABLED", True)
    monkeypatch.setenv("MALVIM_TEST_AUTH_BYPASS", "0")

    client = TestClient(app)
    try:
        r_unauth = client.get("/metrics")
        assert r_unauth.status_code == 401

        r_ok = client.get("/metrics", headers={"X-API-Key": settings.ANALYST_API_KEY})
        assert r_ok.status_code == 200
        assert r_ok.headers["content-type"].startswith("text/plain")
        text = r_ok.text
        for metric in (
            "malvim_active_sessions ",
            'malvim_cluster_tasks{status="queued"} ',
            'malvim_cluster_tasks{status="running"} ',
            'malvim_cluster_tasks{status="completed"} ',
            'malvim_cluster_tasks{status="failed"} ',
            'malvim_cluster_tasks{status="cancelled"} ',
            "malvim_vault_entries_total 1",
            "malvim_host_ram_available_bytes ",
            "malvim_host_disk_free_bytes ",
            "malvim_controlled_egress_enabled ",
        ):
            assert metric in text, f"Missing Prometheus metric line: {metric}"
    finally:
        object.__setattr__(settings, "AUTH_ENABLED", prev_auth)
        if prev_bypass is None:
            os.environ.pop("MALVIM_TEST_AUTH_BYPASS", None)
        else:
            os.environ["MALVIM_TEST_AUTH_BYPASS"] = prev_bypass


def test_ci_has_docker_smoke_build_and_dockerignore() -> None:
    """Verify CI validates both Dockerfiles plus lint/security checks and .dockerignore excludes golden images/secrets."""
    ci_yml = (PROJECT_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "docker-smoke:" in ci_yml
    assert "file: Dockerfile" in ci_yml
    assert "file: deploy/Dockerfile" in ci_yml
    assert "import app.main; assert app.main.app" in ci_yml
    assert "lint-security:" in ci_yml
    assert "ruff check" in ci_yml
    assert "bandit" in ci_yml

    dockerignore = (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8")
    for pattern in ("guest/images/*.qcow2", ".venv", "frontend/node_modules", ".env.*", "secrets.env"):
        assert pattern in dockerignore
