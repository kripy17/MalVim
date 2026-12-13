from __future__ import annotations

import importlib.util
from pathlib import Path

from app.telemetry.models import is_internal_infra_target_path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_guest_agent():
    spec = importlib.util.spec_from_file_location("guest_agent_w47", REPO_ROOT / "guest" / "agent.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_exec_mirror_log_filtered_as_infra() -> None:
    agent_mod = _load_guest_agent()
    assert agent_mod._is_infra_volatile_path("/tmp/.malvim_exec.log") is True
    assert is_internal_infra_target_path("/tmp/.malvim_exec.log", "/usr/bin/xterm") is True
    assert is_internal_infra_target_path("/tmp/.malvim_exec.log", "/tmp/evil.elf") is False


def test_guest_x11_console_and_mirror_config() -> None:
    agent_mod = _load_guest_agent()
    agent_src = (REPO_ROOT / "guest" / "agent.py").read_text(encoding="utf-8")
    launcher_src = (REPO_ROOT / "guest" / "agent_launcher.sh").read_text(encoding="utf-8")
    cidata_src = (REPO_ROOT / "guest" / "make_cidata_iso.py").read_text(encoding="utf-8")
    build_sh = (REPO_ROOT / "guest" / "build_image.sh").read_text(encoding="utf-8")

    assert "/tmp/.malvim_exec.log" in agent_src
    assert "_is_gui_browser_target" in agent_src
    assert "_open_x11_console" in agent_src

    assert agent_mod._is_gui_browser_target(Path("/tmp/url_launcher.sh"), "url_launcher.sh") is True
    assert agent_mod._is_gui_browser_target(Path("/tmp/w47_dropper.sh"), "w47_dropper.sh") is False

    for src in (launcher_src, cidata_src, build_sh):
        assert "XTerm*faceSize: 13" in src
        assert "116x32+24+24" in src

    assert "menu.xml" in launcher_src
    assert "xrandr -s 1280x800" in launcher_src


def test_frontend_cockpit_and_vnc_declutter_invariants() -> None:
    vnc_src = (REPO_ROOT / "frontend" / "src" / "deck" / "left" / "VncDeck.tsx").read_text(encoding="utf-8")
    cockpit_src = (REPO_ROOT / "frontend" / "src" / "deck" / "AnalystCockpit.tsx").read_text(encoding="utf-8")
    causality_src = (REPO_ROOT / "frontend" / "src" / "deck" / "right" / "CausalityDeck.tsx").read_text(encoding="utf-8")
    tel_src = (REPO_ROOT / "frontend" / "src" / "deck" / "left" / "CockpitTelemetryDeck.tsx").read_text(encoding="utf-8")

    # VncDeck: symbol-aware paste, ResizeObserver, Fit vs 1:1 split classes, non-0x0 hidden state
    assert "typeTextIntoRfb" in vnc_src
    assert "SHIFTED_SYMBOL_MAP" in vnc_src
    assert "ResizeObserver" in vnc_src
    assert "opacity-0 pointer-events-none -z-10" in vnc_src
    assert "[&>canvas]:max-w-none [&>canvas]:max-h-none" in vnc_src
    assert 'setViewMode(\'screen\')' in vnc_src

    # AnalystCockpit: single slim header + no duplicate top pulsing banner
    assert 'id="banner-honey-vault-alert"' not in cockpit_src
    assert 'id="banner-evasion-thwarted-alert"' not in cockpit_src
    assert 'id="honey-vault-alert"' in cockpit_src
    assert 'id="btn-cockpit-more-actions"' in cockpit_src

    # CausalityDeck: single row + Forensics dropdown
    assert 'id="btn-causality-forensics-menu"' in causality_src
    assert "flex-nowrap" in causality_src

    # CockpitTelemetryDeck: compact 6-column HTTP table
    assert "<th className=\"px-2 py-1.5\">URL / Target</th>" in tel_src
    assert "colSpan={6}" in tel_src
