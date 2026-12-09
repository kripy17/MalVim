"""Wave 40 polish and hardening regression tests:
1. Complete MITRE_TACTIC_MAP coverage across all backend/guest/rules T1xxx IDs (zero Unknown Technique).
2. Distinct T1552 vs T1552.001 resolution and protocol-qualified Suricata titles.
3. Golden image read-only permissions (0444) and Windows 10 QEMU command builder sanity.
"""

from __future__ import annotations

import re
import stat
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "backend"))

from app.analysis.rule_synthesizer import RuleSynthesizer
from app.analysis.verdict import MITRE_TACTIC_MAP, calculate_verdict
from app.hypervisor.models import OSProfile, SessionConfig
from app.hypervisor.session_manager import HypervisorSession, get_required_profile_ram_mb
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent


def test_all_emitted_mitre_ids_resolve_without_unknown_technique() -> None:
    """Every T1xxx ATT&CK ID referenced in backend/, guest/, YARA, or Sigma rules must resolve cleanly."""
    files = (
        list((PROJECT_ROOT / "backend" / "app").rglob("*.py"))
        + list((PROJECT_ROOT / "backend" / "app" / "analysis" / "rules").rglob("*.yar"))
        + list((PROJECT_ROOT / "backend" / "app" / "analysis" / "sigma_rules").rglob("*.yml"))
        + list((PROJECT_ROOT / "guest").glob("*.py"))
    )
    found_ids: set[str] = set()
    for path in files:
        text = path.read_text(encoding="utf-8", errors="ignore")
        for tid in re.findall(r"T1\d{3}(?:\.\d{3})?", text):
            found_ids.add(tid)

    assert len(found_ids) >= 80
    missing = sorted(tid for tid in found_ids if tid not in MITRE_TACTIC_MAP)
    assert missing == [], f"Missing MITRE_TACTIC_MAP entries: {missing}"

    # Verify T1552, T1552.001, and T1048 produce distinct names through calculate_verdict()
    events = [
        GuestEvent(
            session_id="sess_w40_mitre",
            category="file",
            action="read",
            actor=ActorInfo(pid=901, exe="/bin/cat", cmdline="cat /root/.aws/credentials"),
            target=EventTarget(type="file", path="/root/.aws/credentials"),
            tags=["T1552", "T1552.001", "T1048", "honeytoken:tripped"],
            severity="malicious",
        )
    ]
    verdict = calculate_verdict(events=events, sample_name="w40_probe.sh")
    tech_by_id = {m["id"]: m for m in verdict.mitreTechniques}
    assert tech_by_id["T1552"]["name"] == "Unsecured Credentials"
    assert tech_by_id["T1552.001"]["name"] == "Credentials In Files"
    assert tech_by_id["T1048"]["name"] == "Exfiltration Over Alternative Protocol"
    assert all(m["name"] != "Unknown Technique" for m in verdict.mitreTechniques)


def test_suricata_rules_have_protocol_distinct_titles() -> None:
    """Synthesized Suricata rules for identical host:port across HTTP vs TCP must have distinct titles."""
    synth = RuleSynthesizer()
    r_http = synth.synthesize_suricata(
        c2_ip="198.51.100.88",
        port=8080,
        protocol="http",
        payload_pattern="/gate.php",
    )
    r_tcp = synth.synthesize_suricata(
        c2_ip="198.51.100.88",
        port=8080,
        protocol="tcp",
        payload_pattern="TCP CONNECT 198.51.100.88:8080",
    )
    r_udp = synth.synthesize_suricata(
        c2_ip="any",
        port=53,
        protocol="udp",
        payload_pattern="c2-gate.wave40.internal",
        mitre_technique="T1071.004",
    )

    assert r_http.title == "Suricata (HTTP): C2 198.51.100.88:8080"
    assert r_tcp.title == "Suricata (TCP): C2 198.51.100.88:8080"
    assert r_udp.title == "Suricata (UDP): C2 any:53"
    assert r_http.title != r_tcp.title
    assert r_http.is_validated and r_tcp.is_validated and r_udp.is_validated


def test_windows10_offline_qemu_builder_and_golden_image_permissions(tmp_path: Path) -> None:
    """Validate golden image 0444 permissions and offline Windows 10 QEMU q35/Hyper-V builder."""
    images_dir = PROJECT_ROOT / "guest" / "images"
    for img_name in ("base_linux.qcow2", "base_ubuntu.qcow2", "base_win10.qcow2"):
        img_path = images_dir / img_name
        assert img_path.exists(), f"Missing golden image: {img_path}"
        mode = stat.S_IMODE(img_path.stat().st_mode)
        assert mode == 0o444, f"{img_name} expected mode 0444, got {oct(mode)}"

    assert (images_dir / "unattend.iso").exists()
    assert (PROJECT_ROOT / "guest" / "win_agent.py").exists()
    assert (PROJECT_ROOT / "guest" / "win_agent.ps1").exists()

    assert get_required_profile_ram_mb(OSProfile.WINDOWS_10) == 4096
    cfg = SessionConfig(
        session_id="sess_w40_win10_sanity",
        os_profile=OSProfile.WINDOWS_10,
        custom_sessions_dir=tmp_path,
    )
    sess = HypervisorSession(cfg, vnc_display=5997, ws_port=6097)
    # Prepare fake overlay so build_qemu_args inspects configuration cleanly without booting QEMU
    sess.overlay_path.parent.mkdir(parents=True, exist_ok=True)
    sess.overlay_path.write_bytes(b"")
    args = sess.build_qemu_args()
    joined = " ".join(args)
    assert "-machine q35" in joined
    assert "hv_relaxed" in joined
    assert "hv_time" in joined
    assert any(m in joined for m in ('manufacturer="Dell Inc."', 'manufacturer="LENOVO"', 'manufacturer="HP"'))
    assert "-smp" in joined
