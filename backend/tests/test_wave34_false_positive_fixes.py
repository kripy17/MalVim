"""Wave 34 Tests: Honey-Vault browser staging whitelist, Remcos RAT false-positive guard & HTML HttpSink."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app.analysis.honey_vault import HoneyVaultManager, inspect_path_for_honey_vault
from app.analysis.phishing import generate_url_launcher_script
from app.analysis.rat_config import RatConfigExtractor
from app.network.http_sink import HttpSink
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent


def test_honey_vault_ignores_synthetic_chromium_staging_but_catches_real_decoys() -> None:
    """Verify synthetic /tmp/chromium_profile Login Data never triggers, while real decoys still fire."""
    for benign_path, proc in (
        ("/tmp/chromium_profile/Default/Login Data", "url_launcher.sh"),
        ("/tmp/chromium_profile/Default/Login Data", "chromium"),
        ("/tmp/.chromium/Default/Login Data", "chromium-browser"),
        ("/tmp/web_detonation/Login Data", "curl"),
        ("/.config/chromium/Crash Reports", "chrome_crashpad_handler"),
    ):
        assert inspect_path_for_honey_vault(benign_path, pid=2251, process_name=proc) is None

    mgr = HoneyVaultManager(session_id="sess_w34_hv")
    mgr.process_event(
        GuestEvent(
            session_id="sess_w34_hv",
            category="file",
            action="openat",
            actor=ActorInfo(pid=2251, exe="/tmp/url_launcher.sh"),
            target=EventTarget(type="file", path="/tmp/chromium_profile/Default/Login Data"),
        )
    )
    assert mgr.is_breached is False

    # Real decoy credential paths must still alert immediately
    real_linux = inspect_path_for_honey_vault(
        "/root/.config/google-chrome/Default/Login Data",
        pid=3100,
        process_name="credential_stealer.sh",
    )
    assert real_linux is not None
    assert real_linux.decoy_type == "chrome_login_data"

    real_win = inspect_path_for_honey_vault(
        r"C:\Users\Analyst\AppData\Local\Google\Chrome\User Data\Default\Login Data",
        pid=3101,
        process_name="stealer.exe",
    )
    assert real_win is not None
    assert real_win.decoy_type == "chrome_login_data"

    real_ssh = inspect_path_for_honey_vault("/home/analyst/.ssh/id_rsa", pid=3102, process_name="python3")
    assert real_ssh is not None
    assert real_ssh.decoy_type == "ssh_private_key"


def test_rat_config_ignores_benign_url_launcher_and_port_telemetry() -> None:
    """Verify Remcos and sibling RAT extractors do not trigger false positives on benign URL telemetry."""
    launcher_script = generate_url_launcher_script("http://198.51.100.77/login.php")
    assert RatConfigExtractor.scan_data(launcher_script) is None

    benign_telemetry = "\n".join([
        "2026-12-03T12:19:30Z http://198.51.100.77/login.php",
        "strace:2061:198.51.100.77:80 -1 EINPROGRESS",
        "192.168.100.2:80:keep-alive server=nginx/1.22.0",
        "127.0.0.1:6080:websockify live rfbsession",
        "[settings] timeout=30 retry=3",
    ])
    assert RatConfigExtractor.scan_data(benign_telemetry) is None

    # Real Remcos config must still extract accurately
    remcos_blob = (
        "Remcos Professional Settings\n"
        "Rmc-9A8B7C6D\n"
        "c2.remcos-adversary.com:2404:BreakingSecurityRC4Key|\n"
    )
    cfg = RatConfigExtractor.scan_data(remcos_blob)
    assert cfg is not None
    assert cfg.family == "Remcos"
    assert "c2.remcos-adversary.com" in cfg.c2_servers
    assert 2404 in cfg.ports


@pytest.mark.asyncio
async def test_http_sink_serves_html_for_browser_and_json_for_api_sequentially() -> None:
    """Verify HttpSink keeps connection open for multiple requests and renders HTML for browser pages."""
    sink = HttpSink(host="127.0.0.1", port=0, is_ssl=False, session_id="sess_w34_http")
    await sink.start()
    bound_port = sink.server.sockets[0].getsockname()[1]

    try:
        async with httpx.AsyncClient() as client:
            r_html = await client.get(
                f"http://127.0.0.1:{bound_port}/login.php",
                headers={
                    "User-Agent": "Mozilla/5.0 Chrome/124.0.0.0",
                    "Accept": "text/html,application/xhtml+xml",
                },
                timeout=3.0,
            )
            assert r_html.status_code == 200
            assert "text/html" in r_html.headers.get("content-type", "")
            assert "OpenWare Synthetic HTTP Sink" in r_html.text

            r_json = await client.get(f"http://127.0.0.1:{bound_port}/api/v1/test", timeout=3.0)
            assert r_json.status_code == 200
            assert "application/json" in r_json.headers.get("content-type", "")
            assert r_json.json()["sink"] == "malvim"
    finally:
        await sink.stop()
