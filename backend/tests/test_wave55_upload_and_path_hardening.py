"""Wave 55 tests: Detonation filename sanitization, bounded chunked uploads (413), and strict path containment."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import settings
from app.core.upload import sanitize_upload_filename
from app.hypervisor.models import OSProfile, SessionState, SessionStatus
from app.main import app


def test_sanitize_upload_filename_normalizes_paths_and_control_chars() -> None:
    assert sanitize_upload_filename("../../outside.sh") == "outside.sh"
    assert sanitize_upload_filename(r"C:\Users\victim\AppData\dropper.exe") == "dropper.exe"
    assert sanitize_upload_filename("nested/folder/payload.sh") == "payload.sh"
    assert sanitize_upload_filename("\x00bad\r\nname.bin") == "badname.bin"
    assert sanitize_upload_filename("..") == "sample.bin"
    assert sanitize_upload_filename(".") == "sample.bin"
    assert sanitize_upload_filename("") == "sample.bin"
    assert sanitize_upload_filename(None, default="injected.bin") == "injected.bin"


@pytest.mark.asyncio
async def test_detonate_filename_traversal_and_nested_archive_containment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.api import sessions as sessions_api

    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir(parents=True)

    mgr = sessions_api.get_manager()
    orig_mgr_dir = mgr._sessions_dir
    orig_settings_dir = settings.SESSIONS_DIR
    mgr._sessions_dir = sessions_dir
    object.__setattr__(settings, "SESSIONS_DIR", sessions_dir)

    created_configs = []

    async def _fake_create_session(cfg):
        created_configs.append(cfg)
        sess = MagicMock()
        sess.session_id = cfg.session_id
        sess.session_dir = (cfg.custom_sessions_dir or sessions_dir) / cfg.session_id
        sess.ws_port = 0
        sess.status = SessionStatus(
            session_id=cfg.session_id,
            state=SessionState.RUNNING,
            sample_name=cfg.sample_path.name if cfg.sample_path else "",
            os_profile=cfg.os_profile.value,
        )
        sess.spawn = AsyncMock()
        return sess

    monkeypatch.setattr(mgr, "create_session", _fake_create_session)
    monkeypatch.setattr(
        sessions_api,
        "resolve_os_base_image",
        lambda prof: (Path(__file__), "native"),
    )

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1. Path traversal filename ../../outside.sh lands strictly inside session_dir/outside.sh
            resp = await client.post(
                "/api/v1/sessions/detonate",
                files={"file": ("../../outside.sh", io.BytesIO(b"#!/bin/sh\necho hi\n"), "text/x-shellscript")},
                data={"os_profile": "linux_alpine", "timeout_sec": "60"},
            )
            assert resp.status_code == 201, resp.text
            data = resp.json()
            assert data["sample_metadata"]["name"] == "outside.sh"
            sid1 = data["session_id"]
            assert (sessions_dir / sid1 / "outside.sh").exists()
            assert not (tmp_path / "outside.sh").exists()
            assert not (sessions_dir / "outside.sh").exists()

            # 2. Nested archive entry path (folder/payload.sh) extracts cleanly inside session_dir
            zbuf = io.BytesIO()
            with zipfile.ZipFile(zbuf, "w") as zf:
                zf.writestr("folder/payload.sh", b"#!/bin/sh\nid\n")
            resp_zip = await client.post(
                "/api/v1/sessions/detonate",
                files={"file": ("bundle.zip", io.BytesIO(zbuf.getvalue()), "application/zip")},
                data={
                    "os_profile": "linux_alpine",
                    "selected_entry": "folder/payload.sh",
                    "timeout_sec": "60",
                },
            )
            assert resp_zip.status_code == 201, resp_zip.text
            zdata = resp_zip.json()
            sid2 = zdata["session_id"]
            assert zdata["sample_metadata"]["name"] == "payload.sh"
            assert (sessions_dir / sid2 / "payload.sh").read_bytes() == b"#!/bin/sh\nid\n"
    finally:
        mgr._sessions_dir = orig_mgr_dir
        object.__setattr__(settings, "SESSIONS_DIR", orig_settings_dir)


@pytest.mark.asyncio
async def test_bounded_upload_returns_413_across_endpoints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.api import sessions as sessions_api

    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir(parents=True)
    sid = "sess_w55_limit_01"
    s_dir = sessions_dir / sid
    s_dir.mkdir()

    fake_session = SimpleNamespace(
        session_id=sid,
        session_dir=s_dir,
        os_profile=OSProfile.LINUX_ALPINE,
        status=SessionStatus(session_id=sid, state=SessionState.RUNNING, sample_name="clean.sh"),
        static_result=None,
        sample_name="clean.sh",
        inject_file=AsyncMock(return_value=True),
        drop_guest_payload=AsyncMock(return_value={"status": "dropped"}),
    )

    mgr = sessions_api.get_manager()
    monkeypatch.setattr(mgr, "get_session", lambda target_id: fake_session if target_id == sid else None)
    monkeypatch.setattr(
        sessions_api,
        "resolve_os_base_image",
        lambda prof: (Path(__file__), "native"),
    )

    orig_limit = settings.MAX_SAMPLE_UPLOAD_BYTES
    object.__setattr__(settings, "MAX_SAMPLE_UPLOAD_BYTES", 256)
    oversize_payload = b"A" * 512

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            r_det = await client.post(
                "/api/v1/sessions/detonate",
                files={"file": ("big.sh", io.BytesIO(oversize_payload), "application/octet-stream")},
                data={"os_profile": "linux_alpine"},
            )
            assert r_det.status_code == 413

            r_drop = await client.post(
                f"/api/v1/sessions/{sid}/drop",
                files={"file": ("big_drop.sh", io.BytesIO(oversize_payload), "application/octet-stream")},
            )
            assert r_drop.status_code == 413

            r_inj = await client.post(
                f"/api/v1/sessions/{sid}/inject_file",
                files={"file": ("../../big_inj.sh", io.BytesIO(oversize_payload), "application/octet-stream")},
            )
            assert r_inj.status_code == 413

            r_cluster = await client.post(
                "/api/v1/cluster/tasks/upload",
                files={"file": ("big_cluster.bin", io.BytesIO(oversize_payload), "application/octet-stream")},
            )
            assert r_cluster.status_code == 413

            r_elf_file = await client.post(
                "/api/v1/sessions/triage_elf",
                files={"file": ("big.elf", io.BytesIO(oversize_payload), "application/octet-stream")},
            )
            assert r_elf_file.status_code == 413

            r_elf_raw = await client.post(
                "/api/v1/sessions/triage_elf",
                content=oversize_payload,
            )
            assert r_elf_raw.status_code == 413

            r_analysis = await client.post(
                "/api/v1/analysis/triage_elf",
                files={"file": ("big.elf", io.BytesIO(oversize_payload), "application/octet-stream")},
            )
            assert r_analysis.status_code == 413

            # Confirm small inject normalizes filename cleanly
            r_small_inj = await client.post(
                f"/api/v1/sessions/{sid}/inject_file",
                files={"file": ("nested/dir/../../safe_helper.sh", io.BytesIO(b"echo ok"), "text/plain")},
            )
            assert r_small_inj.status_code == 200
            inj_json = r_small_inj.json()
            assert inj_json["filename"] == "safe_helper.sh"
            assert inj_json["dest_path"] == "/root/Desktop/safe_helper.sh"
    finally:
        object.__setattr__(settings, "MAX_SAMPLE_UPLOAD_BYTES", orig_limit)


@pytest.mark.asyncio
async def test_session_id_validation_and_artifact_is_relative_to(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.api import sessions as sessions_api

    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir(parents=True)
    sid = "sess_w55"
    s_dir = sessions_dir / sid
    s_dir.mkdir()
    (s_dir / "legit.txt").write_text("ok", encoding="utf-8")

    # Sibling prefix directory that previously fooled str.startswith()
    sibling_dir = sessions_dir / "sess_w55_sibling"
    sibling_dir.mkdir()
    (sibling_dir / "secret.txt").write_text("secret", encoding="utf-8")

    # Symlink inside s_dir pointing outside s_dir
    escape_link = s_dir / "link_outside.txt"
    escape_link.symlink_to(sibling_dir / "secret.txt")

    # Noise files inside s_dir should not override actual sample on GET /sample
    (s_dir / "00_qemu.log").write_text("qemu debug log", encoding="utf-8")
    (s_dir / "disk.qcow2").write_bytes(b"QFI\xfb")
    (s_dir / "w55_real.sh").write_text("#!/bin/sh\necho w55\n", encoding="utf-8")
    (s_dir / "report.json").write_text(
        '{"session_id":"sess_w55","sample":{"name":"w55_real.sh"}}',
        encoding="utf-8",
    )

    mgr = sessions_api.get_manager()
    orig_mgr_dir = mgr._sessions_dir
    orig_settings_dir = settings.SESSIONS_DIR
    mgr._sessions_dir = sessions_dir
    object.__setattr__(settings, "SESSIONS_DIR", sessions_dir)
    monkeypatch.setattr(mgr, "get_session", lambda target_id: None)

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            for bad_sid in ("bad$id", "bad..id", "bad%5Cid", "-bad_lead"):
                r_pdf = await client.get(f"/api/v1/sessions/{bad_sid}/report.pdf")
                assert r_pdf.status_code == 400
                r_sample = await client.get(f"/api/v1/sessions/{bad_sid}/sample")
                assert r_sample.status_code == 400
                r_dumps = await client.get(f"/api/v1/sessions/{bad_sid}/memory/dumps")
                assert r_dumps.status_code == 400
                r_dump_post = await client.post(f"/api/v1/sessions/{bad_sid}/memory/dump", json={"synthetic": True})
                assert r_dump_post.status_code == 400

            # Encoded slash in multi-segment URL fails cleanly with 400/404 without reaching handler
            assert (await client.get("/api/v1/sessions/..%2Fescape/report.pdf")).status_code in (400, 404)

            # Direct helper/endpoint guard rejects raw dot-dot segments too
            with pytest.raises(sessions_api.HTTPException) as exc_info:
                await sessions_api.download_defanged_artifact("../escape", "sample")
            assert exc_info.value.status_code == 400

            r_create_bad = await client.post(
                "/api/v1/sessions",
                json={"os_profile": "linux_alpine", "session_id": "../../escape"},
            )
            assert r_create_bad.status_code == 400

            # Valid artifact download inside s_dir succeeds
            r_ok = await client.get(f"/api/v1/sessions/{sid}/artifacts/legit.txt")
            assert r_ok.status_code == 200

            # Symlink escaping s_dir into sibling_dir is blocked by is_relative_to() with HTTP 400
            r_sym = await client.get(f"/api/v1/sessions/{sid}/artifacts/link_outside.txt")
            assert r_sym.status_code == 400

            # GET /sample returns w55_real.sh rather than 00_qemu.log or disk.qcow2
            r_real_sample = await client.get(f"/api/v1/sessions/{sid}/sample")
            assert r_real_sample.status_code == 200
            assert b"echo w55" in r_real_sample.content
    finally:
        mgr._sessions_dir = orig_mgr_dir
        object.__setattr__(settings, "SESSIONS_DIR", orig_settings_dir)
