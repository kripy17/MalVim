"""Unit and Integration Tests for Phase H4: Production Appliance Packaging & Single-Port Gateway.

Validates:
1. Nginx reverse proxy configuration parsing and location block routing.
2. Production Systemd service unit directives (SupplementaryGroups, LimitNOFILE, Restart).
3. Rootless Dockerfile multi-stage structure and docker-compose.yml hardware passthrough.
4. Appliance setup wizard execution (scripts/setup_appliance.sh --check-only).
"""

from __future__ import annotations

import subprocess
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def test_nginx_appliance_configuration():
    """Verify deploy/nginx.conf defines unified single-port routing for all OpenWare services."""
    nginx_conf = PROJECT_ROOT / "deploy" / "nginx.conf"
    assert nginx_conf.is_file(), "deploy/nginx.conf must exist"

    content = nginx_conf.read_text(encoding="utf-8")

    # 1. Port & Size Directives
    assert "listen 80;" in content
    assert "client_max_body_size" in content

    # 2. Static Frontend Single Page App
    assert "location / {" in content
    assert "try_files $uri $uri/ /index.html;" in content

    # 3. Offline CyberChef
    assert "location /cyberchef/ {" in content

    # 4. REST API Gateway
    assert "location /api/ {" in content
    assert "proxy_pass http://127.0.0.1:8000/api/;" in content

    # 5. SSE Unbuffered Streaming
    assert "proxy_buffering off;" in content
    assert "chunked_transfer_encoding off;" in content

    # 6. noVNC WebSocket Reverse Proxy
    assert "location /vnc/ {" in content
    assert "proxy_set_header Upgrade $http_upgrade;" in content
    assert 'proxy_set_header Connection "upgrade";' in content


def test_systemd_service_units():
    """Verify deploy/malvim-backend.service configuration adheres to hardware & security standards."""
    service_file = PROJECT_ROOT / "deploy" / "malvim-backend.service"
    assert service_file.is_file(), "deploy/malvim-backend.service must exist"

    content = service_file.read_text(encoding="utf-8")

    assert "SupplementaryGroups=kvm" in content
    assert "Restart=always" in content
    assert "RestartSec=5s" in content
    assert "LimitNOFILE=65535" in content
    assert "WorkingDirectory=/home/kripy/Projects/MalVim/backend" in content
    assert "uvicorn app.main:app" in content

    # Check proxy service unit
    proxy_service = PROJECT_ROOT / "deploy" / "malvim-proxy.service"
    assert proxy_service.is_file(), "deploy/malvim-proxy.service must exist"
    proxy_content = proxy_service.read_text(encoding="utf-8")
    assert "nginx" in proxy_content
    assert "Restart=always" in proxy_content


def test_docker_appliance_packaging():
    """Verify deploy/Dockerfile and deploy/docker-compose.yml configuration."""
    dockerfile = PROJECT_ROOT / "deploy" / "Dockerfile"
    compose_file = PROJECT_ROOT / "deploy" / "docker-compose.yml"
    entrypoint_script = PROJECT_ROOT / "deploy" / "entrypoint.sh"

    assert dockerfile.is_file(), "deploy/Dockerfile must exist"
    assert compose_file.is_file(), "deploy/docker-compose.yml must exist"
    assert entrypoint_script.is_file(), "deploy/entrypoint.sh must exist"

    dockerfile_content = dockerfile.read_text(encoding="utf-8")
    assert "FROM node:20-alpine AS frontend-builder" in dockerfile_content
    assert "FROM python:3.12-slim" in dockerfile_content
    assert "qemu-system-x86" in dockerfile_content
    assert "nginx" in dockerfile_content
    assert "EXPOSE 80" in dockerfile_content

    compose_content = compose_file.read_text(encoding="utf-8")
    assert "/dev/kvm:/dev/kvm" in compose_content
    assert '"80:80"' in compose_content or "'80:80'" in compose_content or "80:80" in compose_content
    assert "vault_data:" in compose_content

    entrypoint_content = entrypoint_script.read_text(encoding="utf-8")
    assert "nginx" in entrypoint_content
    assert "uvicorn app.main:app" in entrypoint_content


def test_setup_appliance_script_check_only():
    """Verify scripts/setup_appliance.sh runs diagnostic verification and exits with code 0."""
    script_path = PROJECT_ROOT / "scripts" / "setup_appliance.sh"
    assert script_path.is_file(), "scripts/setup_appliance.sh must exist"
    assert (script_path.stat().st_mode & 0o111) != 0, "scripts/setup_appliance.sh must be executable"

    result = subprocess.run(
        ["bash", str(script_path), "--check-only"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"setup_appliance.sh failed with output:\n{result.stdout}\n{result.stderr}"
    assert "OPENWARE PRODUCTION APPLIANCE VALIDATION PASSED" in result.stdout
