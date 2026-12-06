"""Wave 37 Tests: Clean Interactive VM Verdict Hygiene & Ubuntu 24.04 X11 GUI Desktop."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.analysis.phishing import generate_url_launcher_script  # noqa: E402
from app.analysis.verdict import calculate_verdict  # noqa: E402
from app.hypervisor.virtio_reader import enrich_event_heuristics  # noqa: E402
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent  # noqa: E402


def _load_guest_agent_module():
    agent_path = REPO_ROOT / "guest" / "agent.py"
    spec = importlib.util.spec_from_file_location("malvim_guest_agent", agent_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_guest_agent_filters_infra_paths_and_xorg_processes() -> None:
    """Internal X11/Openbox/agent paths and processes must be filtered, while real drops stay flagged."""
    agent_mod = _load_guest_agent_module()

    assert agent_mod._is_infra_volatile_path("/tmp/.X0-lock") is True
    assert agent_mod._is_infra_volatile_path("/tmp/xorg_boot.log") is True
    assert agent_mod._is_infra_volatile_path("/tmp/browser.log") is True
    assert agent_mod._is_infra_volatile_path("/tmp/.malvim_trace_1234.log") is True
    assert agent_mod._is_infra_volatile_path("/tmp/evil_dropper.sh") is False
    assert agent_mod._is_infra_volatile_path("/tmp/.hidden_c2") is False

    assert agent_mod._is_infra_agent_process("/usr/local/bin/python3", "python3 /usr/local/bin/agent.py") is True
    assert agent_mod._is_infra_agent_process("/usr/lib/xorg/Xorg", "/usr/lib/xorg/Xorg :0 vt1") is True
    assert agent_mod._is_infra_agent_process("/usr/bin/openbox", "openbox --config-file /root/.config/openbox/rc.xml") is True
    assert agent_mod._is_infra_agent_process("/tmp/malware.elf", "/tmp/malware.elf --beacon") is False


def test_virtio_reader_suppresses_x11_lock_false_positive_but_keeps_real_threats() -> None:
    """virtio_reader must not tag /tmp/.X0-lock or /usr/lib/xorg/Xorg as T1059/T1564.001."""
    xorg_lock_ev = GuestEvent(
        session_id="sess_w37_test",
        category="file",
        action="write",
        timestamp_ns=1_000_000,
        actor=ActorInfo(pid=2056, ppid=1, exe="guest.agent", cmdline="/usr/local/bin/agent.py"),
        target=EventTarget(type="file", path="/tmp/.X0-lock"),
        tags=[],
        severity="info",
    )
    enriched_xorg = enrich_event_heuristics(xorg_lock_ev)
    assert enriched_xorg.severity in ("clean", "info")
    assert "T1059" not in enriched_xorg.tags
    assert "T1564.001" not in enriched_xorg.tags

    # Even if an attacker abuses /tmp/.hidden_payload.sh, non-infra actors must still escalate
    malware_drop_ev = GuestEvent(
        session_id="sess_w37_test",
        category="file",
        action="write",
        timestamp_ns=2_000_000,
        actor=ActorInfo(pid=4111, ppid=4110, exe="/bin/sh", cmdline="sh -c ./dropper.sh"),
        target=EventTarget(type="file", path="/tmp/.hidden_payload.sh"),
        tags=["payload:dropped"],
        severity="info",
    )
    enriched_malware = enrich_event_heuristics(malware_drop_ev)
    assert enriched_malware.severity == "suspicious"
    assert "T1059" in enriched_malware.tags
    assert "T1564.001" in enriched_malware.tags


def test_clean_interactive_vm_scores_clean_zero_and_still_detects_dropped_malware() -> None:
    """Clean interactive VMs must score CLEAN 0/100; dropping malware must immediately escalate."""
    clean_events = [
        GuestEvent(
        session_id="sess_w37_test",
            category="file",
            action="write",
            timestamp_ns=1_000_000,
            actor=ActorInfo(pid=2056, ppid=1, exe="guest.agent", cmdline="/usr/local/bin/agent.py"),
            target=EventTarget(type="file", path="/tmp/.X0-lock"),
            tags=["T1059", "T1564.001"],
            severity="suspicious",
        ),
        GuestEvent(
        session_id="sess_w37_test",
            category="process",
            action="execve",
            timestamp_ns=2_000_000,
            actor=ActorInfo(pid=2100, ppid=2056, exe="/usr/lib/xorg/Xorg", cmdline="/usr/lib/xorg/Xorg :0 vt1"),
            target=EventTarget(type="process", path="/usr/lib/xorg/Xorg"),
            tags=["process:spawn"],
            severity="info",
        ),
        GuestEvent(
        session_id="sess_w37_test",
            category="system",
            action="command_output",
            timestamp_ns=3_000_000,
            actor=ActorInfo(pid=2056, ppid=1, exe="/bin/sh", cmdline="id && uname -a"),
            target=EventTarget(type="system", details={"command": "id && uname -a", "exit_code": 0}),
            tags=["analyst:exec"],
            severity="info",
        ),
    ]

    clean_verdict = calculate_verdict(clean_events, network_sinks=[], sample_name="clean_interactive_vm")
    assert clean_verdict.verdict == "CLEAN"
    assert clean_verdict.score == 0
    assert clean_verdict.mitreTechniques == []

    # Same clean_interactive_vm session after analyst drops and runs a credential stealer
    drop_events = clean_events + [
        GuestEvent(
            session_id="sess_w37_test",
            category="file",
            action="honeytoken_exfiltration",
            timestamp_ns=4_000_000,
            actor=ActorInfo(pid=5100, ppid=1, exe="/tmp/stealer.sh", cmdline="/bin/sh /tmp/stealer.sh"),
            target=EventTarget(type="file", path="/root/.aws/credentials"),
            tags=["sample_root", "payload:dropped", "honeytoken:tripped", "T1552.001"],
            severity="malicious",
        )
    ]
    malware_verdict = calculate_verdict(drop_events, network_sinks=[], sample_name="clean_interactive_vm")
    assert malware_verdict.verdict in ("SUSPICIOUS", "MALICIOUS")
    assert malware_verdict.score >= 40


def test_frontend_process_tree_excludes_agent_from_sample_root() -> None:
    """ProcessTreeDag & processTreeBuilder must filter MalVim infra from SAMPLE ROOT and SUSPICIOUS 60."""
    dag_src = (REPO_ROOT / "frontend" / "src" / "deck" / "right" / "ProcessTreeDag.tsx").read_text(encoding="utf-8")
    builder_src = (REPO_ROOT / "frontend" / "src" / "deck" / "services" / "processTreeBuilder.ts").read_text(encoding="utf-8")

    assert "isInternalSandboxInfraNode" in dag_src
    assert "/usr/local/bin/agent.py" in dag_src
    assert "isCleanInteractiveVm" in dag_src
    assert "(node.risk === 'malicious' || node.risk === 'suspicious')" in dag_src

    assert "isInternalSandboxInfraEvent" in builder_src
    assert "isInternalRuntimeTmpPath" in builder_src


def test_phishing_launcher_and_ubuntu_x11_gui_provisioning() -> None:
    """Verify Ubuntu non-snap GUI browser (surf WebKitGTK) and X11 desktop provisioning."""
    script = generate_url_launcher_script("http://198.51.100.77/login.php")
    assert "surf" in script
    assert "WEBKIT_DISABLE_COMPOSITING_MODE=1" in script
    assert "WEBKIT_DISABLE_DMABUF_RENDERER=1" in script
    assert "LIBGL_ALWAYS_SOFTWARE=1" in script

    launcher = (REPO_ROOT / "guest" / "agent_launcher.sh").read_text(encoding="utf-8")
    build_ub = (REPO_ROOT / "guest" / "build_ubuntu.sh").read_text(encoding="utf-8")
    cidata_py = (REPO_ROOT / "guest" / "make_cidata_iso.py").read_text(encoding="utf-8")

    assert "vt7" in launcher and "chvt 7" in launcher
    assert 'application class="Surf"' in launcher
    assert "xrandr -s 1280x800" in launcher
    assert "surf" in build_ub and "openbox" in build_ub and "xserver-xorg-video-vesa" in build_ub
    assert "snapd" not in build_ub
    assert 'application class="Surf"' in cidata_py

    for img_name in ("base_linux.qcow2", "base_ubuntu.qcow2"):
        img_path = REPO_ROOT / "guest" / "images" / img_name
        assert img_path.exists()
        assert (img_path.stat().st_mode & 0o777) == 0o444
