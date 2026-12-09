"""Wave 36 Tests: Ubuntu osProfile hydration, Chromium/SLIRP guestfwd isolation, and user-artifact cloaking."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.analysis.honey_vault import inspect_path_for_honey_vault
from app.analysis.phishing import generate_url_launcher_script
from app.api.sessions import _normalize_os_profile, get_manager
from app.hypervisor.models import OSProfile, SessionConfig
from app.hypervisor.session_manager import HypervisorSession
from app.main import app


def test_normalize_os_profile_handles_enums_and_prefixed_strings() -> None:
    """Verify _normalize_os_profile converts enums and 'osprofile.*' strings cleanly."""
    assert _normalize_os_profile(OSProfile.LINUX_UBUNTU) == "linux_ubuntu"
    assert _normalize_os_profile("osprofile.linux_ubuntu") == "linux_ubuntu"
    assert _normalize_os_profile("OSProfile.WINDOWS_10") == "windows_10"
    assert _normalize_os_profile(None) == "linux_alpine"


def test_session_status_and_connect_status_return_canonical_ubuntu_os_profile(tmp_path: Path) -> None:
    """Verify /status and /connect/status expose 'linux_ubuntu' at top level instead of defaulting/str()-enum."""
    cfg = SessionConfig(
        session_id="sess_w36_ubuntu_prof",
        os_profile=OSProfile.LINUX_UBUNTU,
        custom_sessions_dir=tmp_path,
    )
    session = HypervisorSession(config=cfg, vnc_display=47, ws_port=6147, base_sessions_dir=tmp_path)

    manager = get_manager()
    manager._sessions["sess_w36_ubuntu_prof"] = session
    client = TestClient(app)
    try:
        status_resp = client.get("/api/v1/sessions/sess_w36_ubuntu_prof/status")
        assert status_resp.status_code == 200
        status_body = status_resp.json()
        assert status_body["os_profile"] == "linux_ubuntu"
        assert status_body["session"]["os_profile"] == "linux_ubuntu"

        conn_resp = client.get("/api/v1/sessions/sess_w36_ubuntu_prof/connect/status")
        assert conn_resp.status_code == 200
        conn_body = conn_resp.json()
        assert conn_body["os_profile"] == "linux_ubuntu"
        assert conn_body["protocol"] == "ssh"
    finally:
        manager._sessions.pop("sess_w36_ubuntu_prof", None)


def test_frontend_telemetry_hook_hydrates_os_profile_from_status() -> None:
    """Verify useTelemetryFeed.ts normalizes and hydrates osProfile from /sessions/{id} responses."""
    root = Path(__file__).resolve().parents[2]
    hook_src = (root / "frontend" / "src" / "deck" / "services" / "useTelemetryFeed.ts").read_text(
        encoding="utf-8"
    )
    assert "function normalizeOsProfile" in hook_src
    assert "const resolvedOsProfile = normalizeOsProfile" in hook_src
    assert "osProfile: resolvedOsProfile || prev.osProfile || 'linux_alpine'" in hook_src


def test_phishing_url_launcher_sets_x11_home_and_non_vulkan_chromium_flags() -> None:
    """Verify URL launcher sets HOME=/root and software X11 Chromium flags without Crashpad/Vulkan stalls."""
    script = generate_url_launcher_script("http://198.51.100.77/login.php", client_mode="headless_curl")
    assert "export HOME=/root" in script
    assert "--ozone-platform=x11" in script
    assert "--use-gl=disabled" in script
    assert "--disable-features=Vulkan,CalculateNativeWinOcclusion" in script
    assert "--no-proxy-server" in script
    assert "--password-store=basic" in script
    assert "--user-data-dir=/tmp/chromium_profile" in script


def test_session_manager_uses_per_connection_cmd_guestfwd_when_available(tmp_path: Path) -> None:
    """Verify HTTP/HTTPS/raw-C2 guestfwd rules avoid QEMU SLIRP single-stream sharing when socat/nc exists."""
    cfg = SessionConfig(
        session_id="sess_w36_slirp",
        os_profile=OSProfile.LINUX_ALPINE,
        custom_sessions_dir=tmp_path,
        enable_network=True,
    )
    session = HypervisorSession(config=cfg, vnc_display=48, ws_port=6148, base_sessions_dir=tmp_path)
    cmd_str = " ".join(session.build_qemu_args())
    assert f"guestfwd=tcp:192.168.100.2:80-cmd:" in cmd_str or f"guestfwd=tcp:192.168.100.2:80-tcp:127.0.0.1:{session.http_sink_port}" in cmd_str
    assert "127.0.0.1:" + str(session.http_sink_port) in cmd_str or "127.0.0.1 " + str(session.http_sink_port) in cmd_str


def test_cloaking_user_artifacts_and_zero_honey_vault_false_positives() -> None:
    """Verify Ubuntu/Alpine cloaking seeds benign workstation artifacts with zero Honey-Vault false positives."""
    root = Path(__file__).resolve().parents[2]
    launcher = (root / "guest" / "agent_launcher.sh").read_text(encoding="utf-8")
    cidata_py = (root / "guest" / "make_cidata_iso.py").read_text(encoding="utf-8")
    iso_bytes = (root / "guest" / "images" / "cidata_ubuntu.iso").read_bytes()

    for content in (launcher, cidata_py):
        assert "sprint_notes_q4.md" in content
        assert "docker-compose.yml" in content
        assert "todo_weekly.txt" in content
        assert ".bash_history" in content
        assert "Bookmarks" in content
        assert "Preferences" in content

    assert "local-hostname: eng-" in cidata_py
    assert "local-hostname: malvim-ubuntu" not in cidata_py
    assert b"local-hostname: eng-" in iso_bytes
    assert b"sprint_notes_q4.md" in iso_bytes
    assert 'HOST_PREFIX="ws"' in launcher
    assert 'HOST_PREFIX="eng"' in launcher
    assert "/etc/machine-id" in launcher

    # Benign user artifacts and pre-seeded browser files must never trip Honey-Vault canaries
    benign_paths = [
        "/root/Documents/sprint_notes_q4.md",
        "/root/Documents/architecture_overview.txt",
        "/root/Downloads/docker-compose.yml",
        "/root/Downloads/release-v2.4.1-notes.txt",
        "/root/Desktop/todo_weekly.txt",
        "/root/.bash_history",
        "/root/.config/chromium/Default/Bookmarks",
        "/root/.config/chromium/Default/Preferences",
        "/home/ubuntu/Documents/sprint_notes_q4.md",
        "/tmp/chromium_profile/Default/Bookmarks",
        "/tmp/chromium_profile/Default/Preferences",
        "/tmp/chromium_profile/Default/Login Data",
    ]
    for path in benign_paths:
        assert inspect_path_for_honey_vault(path, pid=2200, process_name="chromium") is None
        assert inspect_path_for_honey_vault(path, pid=2100, process_name="bash") is None
