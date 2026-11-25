"""Unit and integration test suite for password-protected archive extraction,
Zip Slip defense, decompression bomb guard, and zero-reload detonation.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

import pytest
from app.analysis.archive_extractor import (
    ArchiveEntry,
    ArchiveInspectionResult,
    extract_archive_entry,
    inspect_archive,
    is_safe_path,
)
from app.api.sessions import OS_BASE_IMAGES, set_manager
from app.hypervisor.models import OSProfile
from app.hypervisor.overlay import enforce_base_image_readonly
from app.hypervisor.session_manager import SessionManager
from app.main import app
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient

client = TestClient(app)


def test_is_safe_path_valid():
    """Verify safe relative paths are accepted."""
    assert is_safe_path("malware.exe") is True
    assert is_safe_path("folder/sub/agenttesla.exe") is True
    assert is_safe_path("deep/dir/structure/file.bin") is True


def test_is_safe_path_zip_slip_rejection():
    """Verify Zip Slip path traversal sequences raise ValueError."""
    with pytest.raises(ValueError, match="Zip Slip vulnerability detected"):
        is_safe_path("../evil.exe")

    with pytest.raises(ValueError, match="Zip Slip vulnerability detected"):
        is_safe_path("..\\evil.exe")

    with pytest.raises(ValueError, match="Zip Slip vulnerability detected"):
        is_safe_path("folder/../../evil.exe")

    with pytest.raises(ValueError, match="Zip Slip vulnerability detected"):
        is_safe_path("/etc/passwd")

    with pytest.raises(ValueError, match="Zip Slip vulnerability detected"):
        is_safe_path("\\Windows\\System32\\calc.exe")

    with pytest.raises(ValueError, match="Zip Slip vulnerability detected"):
        is_safe_path("C:\\Windows\\System32\\cmd.exe")


def test_inspect_unencrypted_zip():
    """Verify inspection of unencrypted zip with executable detection and recommendation."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("notes.txt", b"Benign text documentation")
        zf.writestr("sub/helper.dll", b"MZ_DLL_BYTES")
        zf.writestr("payload.exe", b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff")

    zip_bytes = buf.getvalue()
    result = inspect_archive(zip_bytes, filename="sample_bundle.zip")

    assert result.is_archive is True
    assert result.archive_type == "zip"
    assert result.is_encrypted is False
    assert result.password_valid is True
    assert len(result.entries) == 3
    assert result.recommended_entry == "payload.exe"

    entry_map = {e.filename: e for e in result.entries}
    assert entry_map["payload.exe"].is_executable is True
    assert entry_map["payload.exe"].is_recommended is True
    assert entry_map["notes.txt"].is_executable is False
    assert entry_map["sub/helper.dll"].is_executable is True


def test_inspect_password_protected_archive():
    """Verify inspection and password validation using default 'infected'."""
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "stealer.exe"
        src.write_bytes(b"MZ\x90\x00stealer_binary_content")
        arch_path = Path(td) / "sample_encrypted.zip"

        subprocess.run(
            ["/usr/bin/7z", "a", "-pinfected", str(arch_path), str(src)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )

        arch_bytes = arch_path.read_bytes()

        # 1. Test with correct password 'infected'
        res_ok = inspect_archive(arch_bytes, filename="sample_encrypted.zip", password="infected")
        assert res_ok.is_archive is True
        assert res_ok.is_encrypted is True
        assert res_ok.password_valid is True
        assert res_ok.recommended_entry == "stealer.exe"

        # 2. Test with incorrect password
        res_bad = inspect_archive(arch_bytes, filename="sample_encrypted.zip", password="wrong_pass_123")
        assert res_bad.is_archive is True
        assert res_bad.is_encrypted is True
        assert res_bad.password_valid is False
        assert "Invalid archive password" in (res_bad.error or "")


def test_inspect_archive_zip_slip_rejection():
    """Verify archive inspection immediately throws on Zip Slip traversal entries."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../etc/cron.d/implant", b"* * * * * root /bin/sh")

    with pytest.raises(ValueError, match="Zip Slip vulnerability detected"):
        inspect_archive(buf.getvalue(), filename="malicious_slip.zip")


def test_inspect_archive_decompression_bomb_rejection():
    """Verify archive inspection refuses decompression bomb exceeding safety limits."""
    # 1. Test uncompressed size limit (> 250MB) via header patch
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("huge_file.bin", b"small_compressed_bytes")

    data = bytearray(buf.getvalue())
    cd_idx = data.find(b"PK\x01\x02")
    assert cd_idx != -1
    import struct
    struct.pack_into("<I", data, cd_idx + 24, 300 * 1024 * 1024)

    with pytest.raises(ValueError, match="Decompression bomb detected"):
        inspect_archive(bytes(data), filename="bomb_size.zip")

    # 2. Test file count limit (> 1000 files)
    buf_count = io.BytesIO()
    with zipfile.ZipFile(buf_count, "w") as zf:
        for i in range(1005):
            zf.writestr(f"f_{i}.txt", b"x")

    with pytest.raises(ValueError, match="Decompression bomb detected"):
        inspect_archive(buf_count.getvalue(), filename="bomb_count.zip")


def test_extract_archive_entry_success():
    """Verify extract_archive_entry extracts targeted payload bytes with password."""
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "dropper.exe"
        expected_bytes = b"MZ\x90\x00special_dropper_signature_data"
        src.write_bytes(expected_bytes)
        arch_path = Path(td) / "package.zip"

        subprocess.run(
            ["/usr/bin/7z", "a", "-pinfected", str(arch_path), str(src)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
        )

        arch_bytes = arch_path.read_bytes()

        name, data = extract_archive_entry(arch_bytes, "package.zip", "dropper.exe", password="infected")
        assert name == "dropper.exe"
        assert data == expected_bytes


def test_extract_archive_entry_zip_slip_rejection():
    """Verify extract_archive_entry refuses to extract Zip Slip entries."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("legit.exe", b"MZ")

    with pytest.raises(ValueError, match="Zip Slip vulnerability detected"):
        extract_archive_entry(buf.getvalue(), "archive.zip", "../../etc/passwd")


def test_api_inspect_archive_endpoint():
    """Verify REST API POST /api/v1/analysis/inspect_archive returns schema."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("agent.exe", b"MZ\x90\x00sample")
        zf.writestr("config.json", b'{"c2": "1.2.3.4"}')

    files = {"file": ("malware_archive.zip", buf.getvalue(), "application/zip")}
    data = {"password": "infected"}

    resp = client.post("/api/v1/analysis/inspect_archive", files=files, data=data)
    assert resp.status_code == 200
    res = resp.json()
    assert res["is_archive"] is True
    assert res["archive_type"] == "zip"
    assert res["is_encrypted"] is False
    assert res["password_valid"] is True
    assert len(res["entries"]) == 2
    assert res["recommended_entry"] == "agent.exe"


@pytest.fixture
def temp_detonate_env():
    """Create isolated test environment with temporary directory and mock base image."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_archive_det_"))
    base_img = tmpdir / "base_linux.qcow2"

    subprocess.run(
        ["qemu-img", "create", "-f", "qcow2", str(base_img), "50M"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    enforce_base_image_readonly(base_img)

    manager = SessionManager(sessions_dir=tmpdir / "sessions")
    manager.check_host_resources = lambda *args, **kwargs: (True, {"has_enough_ram": True, "available_mb": 8192, "required_mb": 2048})
    set_manager(manager)

    yield tmpdir, base_img, manager
    shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.mark.asyncio
async def test_api_detonate_with_archive_selected_entry(temp_detonate_env):
    """Verify POST /api/v1/sessions/detonate extracts selected payload and detonates it."""
    tmpdir, base_img, manager = temp_detonate_env
    transport = ASGITransport(app=app)

    # Build zip containing multiple entries
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.txt", b"Instructions")
        zf.writestr("loader.exe", b"MZ\x90\x00simulated_loader_binary_for_detonation")

    async with AsyncClient(transport=transport, base_url="http://test") as async_client:
        files = {
            "file": ("malware_pack.zip", buf.getvalue(), "application/zip")
        }
        data = {
            "selected_entry": "loader.exe",
            "archive_password": "infected",
            "timeout_sec": "60",
            "ram_mb": "1024",
            "smp_cores": "1",
            "os_profile": "linux_alpine",
        }

        resp = await async_client.post("/api/v1/sessions/detonate", files=files, data=data)
        assert resp.status_code == 201
        res_json = resp.json()
        assert res_json["status"] == "detonating"
        session_id = res_json["session_id"]

        session = manager.get_session(session_id)
        assert session is not None
        # Verify the detonated sample was indeed extracted as loader.exe
        assert session.sample_name == "loader.exe"
        assert session.sample_bytes == b"MZ\x90\x00simulated_loader_binary_for_detonation"
