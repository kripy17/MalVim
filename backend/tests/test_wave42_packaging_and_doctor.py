"""Wave 42 Tests: Packaging, Deployment Alignment, Entrypoint Importability, and `doctor` Parity.

Validates:
1. Root Dockerfile includes socat, genisoimage, e2fsprogs, MALVIM_AUTH_ENABLED=true, and single-worker uvicorn.
2. Root and deploy docker-compose files configure MALVIM_AUTH_ENABLED with non-hardcoded env placeholders.
3. deploy/Dockerfile installs from requirements.txt cleanly (no partial pip || true), with socat/genisoimage/e2fsprogs.
4. deploy/entrypoint.sh and deploy/malvim-backend.service enforce single-worker uvicorn (--workers 1).
5. deploy/nginx.conf unbuffered SSE location matches /api/v1/sessions/.+/(events|stream).
6. Both app.main and backend.app.main import cleanly.
7. doctor.py checks `socat` availability with `sudo apt install -y socat` remediation and supports `--json`.
"""

from __future__ import annotations

import importlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from app.cli.doctor import run_doctor_checks

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def test_root_dockerfile_and_compose_packaging():
    """Verify root Dockerfile and docker-compose.yml include guestfwd/ISO tools and safe auth env config."""
    dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
    for pkg in ("socat", "genisoimage", "e2fsprogs", "qemu-system-x86"):
        assert pkg in dockerfile, f"Missing {pkg} in root Dockerfile"
    assert "MALVIM_AUTH_ENABLED=true" in dockerfile
    assert "PYTHONPATH=/app/backend:/app" in dockerfile
    assert '"--workers", "1"' in dockerfile
    assert '"app.main:app"' in dockerfile

    compose = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "MALVIM_AUTH_ENABLED=${MALVIM_AUTH_ENABLED:-true}" in compose
    assert "MALVIM_ADMIN_API_KEY=${MALVIM_ADMIN_API_KEY:-" in compose
    assert "MALVIM_ANALYST_API_KEY=${MALVIM_ANALYST_API_KEY:-" in compose
    assert "MALVIM_JWT_SECRET=${MALVIM_JWT_SECRET:-" in compose
    assert "openware-admin-secret-key" not in compose
    assert "openware-analyst-secret-key" not in compose


def test_deploy_appliance_packaging_and_single_worker():
    """Verify deploy/Dockerfile, deploy/entrypoint.sh, systemd unit, deploy compose, and nginx SSE alignment."""
    deploy_df = (PROJECT_ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")
    assert "pip install --no-cache-dir -r requirements.txt" in deploy_df
    assert "|| true" not in deploy_df
    for pkg in ("socat", "genisoimage", "e2fsprogs"):
        assert pkg in deploy_df

    deploy_compose = (PROJECT_ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8")
    assert "MALVIM_AUTH_ENABLED=${MALVIM_AUTH_ENABLED:-true}" in deploy_compose
    assert "openware-admin-secret-key" not in deploy_compose

    entrypoint = (PROJECT_ROOT / "deploy" / "entrypoint.sh").read_text(encoding="utf-8")
    assert "--workers 1" in entrypoint
    assert "--workers 2" not in entrypoint
    assert "uvicorn app.main:app" in entrypoint

    service = (PROJECT_ROOT / "deploy" / "malvim-backend.service").read_text(encoding="utf-8")
    assert "--workers 1" in service
    assert "--workers 2" not in service
    assert "uvicorn app.main:app" in service

    nginx_conf = (PROJECT_ROOT / "deploy" / "nginx.conf").read_text(encoding="utf-8")
    assert "location ~ ^/api/v1/sessions/.+/(events|stream)" in nginx_conf


def test_uvicorn_entrypoint_imports():
    """Verify app.main:app and backend.app.main:app both resolve cleanly."""
    mod_app = importlib.import_module("app.main")
    assert hasattr(mod_app, "app")

    env = dict(os.environ)
    env["PYTHONPATH"] = f"{PROJECT_ROOT}:{PROJECT_ROOT / 'backend'}"
    proc = subprocess.run(
        [sys.executable, "-c", "import app.main, backend.app.main; assert app.main.app and backend.app.main.app"],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"Entrypoint import failed: {proc.stderr}"


def test_doctor_socat_check_and_json_cli(monkeypatch):
    """Verify doctor audits socat availability, remediation text, and `--json` CLI flag."""
    report = run_doctor_checks()
    socat_checks = [c for c in report.checks if "socat" in c.name.lower()]
    assert len(socat_checks) == 1
    assert socat_checks[0].category == "network"

    # Simulate missing socat
    orig_which = shutil.which

    def fake_which(cmd: str, *args, **kwargs):
        if cmd == "socat":
            return None
        return orig_which(cmd, *args, **kwargs)

    monkeypatch.setattr(shutil, "which", fake_which)
    missing_report = run_doctor_checks()
    missing_socat = [c for c in missing_report.checks if "socat" in c.name.lower()][0]
    assert missing_socat.status == "error"
    assert "sudo apt install -y socat" in missing_socat.remediation

    monkeypatch.undo()
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PROJECT_ROOT / "backend")
    cli_proc = subprocess.run(
        [sys.executable, "-m", "app.cli.doctor", "--json"],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )
    assert cli_proc.returncode in (0, 1)
    parsed = json.loads(cli_proc.stdout)
    assert "checks" in parsed
    assert any("socat" in c["name"].lower() for c in parsed["checks"])
