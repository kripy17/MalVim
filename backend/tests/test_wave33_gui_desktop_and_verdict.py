"""Wave 33 Tests: Verdict raw_tcp/https target fix, GUI URL launcher & X11 guest provisioning."""

from __future__ import annotations

from pathlib import Path

from app.analysis.phishing import generate_url_launcher_script
from app.analysis.verdict import calculate_verdict
from app.telemetry.models import NetworkSinkEntry


def test_verdict_scores_raw_tcp_and_https_without_target_attribute_error() -> None:
    """Verify calculate_verdict handles NetworkSinkEntry without .target across sinked & intercepted."""
    raw_sinked = NetworkSinkEntry(
        id="rawc2_sinked",
        timestamp="2026-12-03T12:00:00Z",
        type="raw_tcp",
        method="TCP",
        path="192.168.100.2:4444",
        request="BEACON|HWID=999",
        response="ACK|OK",
        bytes=16,
        status="sinked",
    )
    raw_intercepted = NetworkSinkEntry(
        id="rawc2_intercepted",
        timestamp="2026-12-03T12:00:01Z",
        type="raw_tcp",
        method="TCP",
        path="192.168.100.2:4444",
        request="STAGE2|CMD",
        response="ACK|OK",
        bytes=10,
        status="intercepted",
    )
    https_sni_only = NetworkSinkEntry(
        id="https_sni",
        timestamp="2026-12-03T12:00:02Z",
        type="https",
        method="GET",
        path="",
        request="",
        sni="evil-c2.example",
        response="200 OK",
        bytes=42,
        status="sinked",
    )

    for sink in (raw_sinked, raw_intercepted, https_sni_only):
        verdict = calculate_verdict(events=[], network_sinks=[sink])
        assert verdict.score >= 10
        assert any(m["id"] == "T1071.001" for m in verdict.mitreTechniques)
        assert any(
            reason["rule"] == "C2 Network Sink"
            and (sink.request or sink.sni) in reason["reason"]
            for reason in verdict.score_breakdown
        )


def test_generate_url_launcher_script_launches_gui_browser_and_curl() -> None:
    """Verify generate_url_launcher_script retains curl capture and launches Chromium on DISPLAY=:0."""
    target_url = "http://198.51.100.77/login.php"
    script = generate_url_launcher_script(target_url, client_mode="headless_curl")

    assert "curl -k -sL -D /tmp/http_headers.txt" in script
    assert "DISPLAY=:0" in script
    assert "/tmp/.X11-unix/X0" in script
    assert "chromium" in script
    assert "--no-sandbox" in script
    assert "--disable-gpu" in script
    assert '"$TARGET_URL"' in script
    assert '[ "$CLIENT_MODE" != "curl_only" ]' in script


def test_guest_scripts_provision_x11_openbox_and_chromium() -> None:
    """Verify guest provisioning scripts configure Xorg VT1, Openbox, xterm, and Chromium."""
    root = Path(__file__).resolve().parents[2]
    build_sh = (root / "guest" / "build_image.sh").read_text(encoding="utf-8")
    launcher_sh = (root / "guest" / "agent_launcher.sh").read_text(encoding="utf-8")

    for pkg in ("xorg-server", "openbox", "xterm", "chromium", "eudev"):
        assert pkg in build_sh
    assert "truncate -s 1536M" in build_sh
    assert "openbox-session" in build_sh
    assert "tty2::respawn:/sbin/getty" in build_sh
    assert "startx /root/.xinitrc" in build_sh or "xinit /root/.xinitrc" in build_sh
    assert "xinit /root/.xinitrc" in launcher_sh
    assert "bochs" in launcher_sh
    assert "vm.overcommit_memory=1" in launcher_sh
