"""Unit tests for MalVim OS Profile Availability Intelligence and Ubuntu image builder."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_list_os_profiles_endpoint():
    """Verify GET /api/v1/system/profiles returns complete OS inventory with availability."""
    resp = client.get("/api/v1/system/profiles")
    assert resp.status_code == 200
    profiles = resp.json()
    assert isinstance(profiles, list)
    assert len(profiles) >= 4

    profile_map = {p["id"]: p for p in profiles}
    assert "linux_alpine" in profile_map
    assert "linux_ubuntu" in profile_map
    assert "windows_10" in profile_map
    assert "windows_11" in profile_map

    alpine = profile_map["linux_alpine"]
    assert alpine["arch"] == "x86_64"
    assert alpine["setup_cmd"] == "./guest/build_image.sh"
    # Alpine base image exists in guest/images/
    assert alpine["installed"] is True
    assert alpine["size_mb"] > 0

    ubuntu = profile_map["linux_ubuntu"]
    assert ubuntu["setup_cmd"] == "./guest/build_ubuntu.sh"
    assert "Ubuntu 24.04" in ubuntu["name"]


def test_uninstalled_profile_detonation_returns_400(tmp_path):
    """Attempting to detonate on an uninstalled OS profile returns HTTP 400 with setup instructions."""
    dummy_sample = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"
    files = {"file": ("test.exe", dummy_sample, "application/octet-stream")}
    data = {"os_profile": "windows_11"}

    resp = client.post("/api/v1/sessions/detonate", files=files, data=data)
    assert resp.status_code == 400
    detail = resp.json().get("detail", "")
    assert "not found" in detail and "provision image" in detail


def test_build_ubuntu_script_executable_and_dry_run():
    """Verify guest/build_ubuntu.sh syntax and dry-run output."""
    script = Path("guest/build_ubuntu.sh")
    assert script.exists(), "guest/build_ubuntu.sh must exist"
    assert (script.stat().st_mode & 0o111) != 0, "guest/build_ubuntu.sh must be executable"

    # Check-only run
    res_check = subprocess.run(["./guest/build_ubuntu.sh", "--check-only"], capture_output=True, text=True)
    assert res_check.returncode == 0
    assert "Check-only complete" in res_check.stdout

    # Dry-run
    res_dry = subprocess.run(["./guest/build_ubuntu.sh", "--dry-run"], capture_output=True, text=True)
    assert res_dry.returncode == 0
    assert "Dry-run complete" in res_dry.stdout
    assert "base_ubuntu.qcow2" in res_dry.stdout


def test_cidata_iso_generation_and_cloud_init_content(tmp_path: Path):
    """Verify guest/make_cidata_iso.py generates compliant ISO with tty1 autologin and agent service."""
    import sys
    guest_dir = str(Path(__file__).resolve().parent.parent.parent / "guest")
    if guest_dir not in sys.path:
        sys.path.insert(0, guest_dir)

    from make_cidata_iso import build_cidata_iso, DEFAULT_USER_DATA, DEFAULT_META_DATA

    # Verify cloud-init user-data contents
    assert "bootcmd:" in DEFAULT_USER_DATA
    assert "/etc/systemd/system/getty@tty1.service.d/autologin.conf" in DEFAULT_USER_DATA
    assert "--autologin root" in DEFAULT_USER_DATA
    assert "malvim-agent.service" in DEFAULT_USER_DATA
    assert "systemctl enable --now malvim-agent.service" in DEFAULT_USER_DATA
    assert "/usr/local/bin/agent_launcher.sh" in DEFAULT_USER_DATA
    assert "modprobe 9pnet_virtio 9p" in DEFAULT_USER_DATA
    assert "systemctl restart getty@tty1.service" in DEFAULT_USER_DATA

    # Build ISO into tmp_path
    iso_out = tmp_path / "test_cidata.iso"
    res_path = build_cidata_iso(iso_out)
    assert res_path.exists()
    assert res_path.stat().st_size > 0

    # Verify ISO has CD001 identifier
    content = iso_out.read_bytes()
    assert b"CD001" in content
    assert b"cidata" in content.lower()
