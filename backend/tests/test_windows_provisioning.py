"""
Unit tests for Windows 10/11 VM Provisioning, Neutralization, and SOC Tooling Staging.
Verifies unattended XML specifications, PowerShell neutralization, Sysmon configurations,
and hypervisor hardware flag compositions.
"""

import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from app.hypervisor.models import OSProfile, SessionConfig, SessionState
from app.hypervisor.session_manager import HypervisorSession


@pytest.fixture
def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent.parent


def test_windows_qemu_hardware_args():
    """Verify Windows 10/11 hardware flags: q35, Hyper-V, 4GB RAM, 2 vCPUs, and anti-cloak SMBIOS."""
    cfg = SessionConfig(
        session_id="win-prov-test-01",
        os_profile=OSProfile.WINDOWS_10,
        ram_mb=1024,  # Under-allocated, should be boosted to 4096
        smp_cores=1,  # Under-allocated, should be boosted to 2
        enable_kvm=False,
        enable_virtio=True,
        enable_network=True,
    )
    session = HypervisorSession(config=cfg, vnc_display=7, ws_port=6087)

    # Assert automatic resource scaling
    assert session.config.ram_mb >= 4096
    assert session.config.smp_cores >= 2

    args = session.build_qemu_args()

    # Machine type & CPU
    assert "-machine" in args
    machine_idx = args.index("-machine")
    assert args[machine_idx + 1] == "q35"

    assert "-cpu" in args
    cpu_idx = args.index("-cpu")
    cpu_val = args[cpu_idx + 1]
    assert "hv_relaxed" in cpu_val
    assert "hv_spinlocks=0x1fff" in cpu_val
    assert "hv_vapic" in cpu_val
    assert "hv_time" in cpu_val

    # Anti-Sandbox Cloaking diversified OEM & BIOS strings
    assert "-smbios" in args
    smbios_values = [args[i + 1] for i, arg in enumerate(args) if arg == "-smbios"]
    assert any(v in s for s in smbios_values for v in ("American Megatrends Inc.", "LENOVO", "HP"))
    assert any(p in s for s in smbios_values for p in ("OptiPlex 7090", "ThinkCentre M920q", "EliteDesk 800 G6"))
    assert any(b in s for s in smbios_values for b in ("0XG59M", "313B", "870C"))

    # Display & VirtIO Channels
    assert "-vga" in args
    assert args[args.index("-vga") + 1] == "std"
    assert any("virtio-serial-pci" in arg for arg in args)
    assert any("virtio-net-pci" in arg for arg in args)


def test_autounattend_xml_schema_and_drivers(repo_root: Path):
    """Verify autounattend.xml is valid XML and contains all VirtIO drivers and partition steps."""
    xml_path = repo_root / "guest" / "provision_windows" / "autounattend.xml"
    assert xml_path.exists(), f"Missing {xml_path}"

    tree = ET.parse(xml_path)
    root = tree.getroot()

    xml_text = xml_path.read_text(encoding="utf-8")

    # Check namespaces and core settings
    assert "urn:schemas-microsoft-com:unattend" in root.tag or "unattend" in root.tag

    # Verify VirtIO Driver Paths injected during WinPE pass
    assert "viostor" in xml_text
    assert "NetKVM" in xml_text
    assert "vioserial" in xml_text
    assert "balloon" in xml_text

    # Verify Disk Partitioning (MBR / Primary partitions)
    assert "<WillWipeDisk>true</WillWipeDisk>" in xml_text
    assert "<Type>Primary</Type>" in xml_text

    # Verify Automated Account & AutoLogon
    assert "<Name>malvim</Name>" in xml_text
    assert "<Group>Administrators</Group>" in xml_text
    assert "<AutoLogon>" in xml_text
    assert "<Username>malvim</Username>" in xml_text

    # Verify FirstLogonCommands invoke neutralization and SOC staging scripts
    assert "provision_neutralize.ps1" in xml_text
    assert "setup_soc_tools.ps1" in xml_text


def test_provision_neutralize_ps1_content(repo_root: Path):
    """Verify PowerShell neutralization script neutralizes Defender, UAC, SmartScreen, and sleep."""
    script_path = repo_root / "guest" / "provision_windows" / "provision_neutralize.ps1"
    assert script_path.exists(), f"Missing {script_path}"

    content = script_path.read_text(encoding="utf-8")

    # Windows Defender
    assert "DisableRealtimeMonitoring" in content
    assert "DisableBehaviorMonitoring" in content
    assert "DisableIOAVProtection" in content
    assert "DisableAntiSpyware" in content
    assert "ExclusionPath" in content

    # UAC Prompts
    assert "EnableLUA" in content
    assert "ConsentPromptBehaviorAdmin" in content

    # SmartScreen
    assert "SmartScreenEnabled" in content
    assert "EnableSmartScreen" in content

    # Windows Update & Telemetry services
    assert "wuauserv" in content
    assert "WerSvc" in content
    assert "DiagTrack" in content

    # Power settings (stay awake)
    assert "powercfg /change standby-timeout-ac 0" in content
    assert "powercfg /hibernate off" in content

    # Transparent firewall bypass for network sinks
    assert "Set-NetFirewallProfile" in content


def test_setup_soc_tools_ps1_and_sysmon_config(repo_root: Path):
    """Verify setup_soc_tools stages Sysmon, PE-sieve, Autorunsc, and registers win_agent.bat."""
    script_path = repo_root / "guest" / "provision_windows" / "setup_soc_tools.ps1"
    assert script_path.exists(), f"Missing {script_path}"
    content = script_path.read_text(encoding="utf-8")

    # Directories
    assert r"C:\MalVim" in content
    assert r"C:\MalVim\tools" in content

    # Sysmon installation
    assert "sysmonconfig-export.xml" in content
    assert "sysmon64.exe" in content
    assert "-accepteula" in content

    # In-memory & persistence forensic tools
    assert "pe-sieve64.exe" in content
    assert "autorunsc.exe" in content

    # In-guest agent batch launcher & registry Run key
    assert "win_agent.bat" in content
    assert "MalVimAgent" in content
    assert r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" in content

    # Verify Sysmon XML configuration validity
    sysmon_xml_path = repo_root / "guest" / "provision_windows" / "sysmonconfig-export.xml"
    assert sysmon_xml_path.exists()
    sysmon_tree = ET.parse(sysmon_xml_path)
    sysmon_root = sysmon_tree.getroot()
    assert sysmon_root.tag == "Sysmon"
    sysmon_text = sysmon_xml_path.read_text(encoding="utf-8")
    assert "EventFiltering" in sysmon_text
    assert "ProcessCreate" in sysmon_text
    assert "NetworkConnect" in sysmon_text


@pytest.mark.asyncio
async def test_windows_offline_fallback(tmp_path: Path):
    """Verify graceful error reporting when base_win10.qcow2 is missing, and success with custom_base_image."""
    cfg = SessionConfig(
        session_id="win-fallback-01",
        os_profile=OSProfile.WINDOWS_10,
        custom_base_image=tmp_path / "nonexistent_base_win10.qcow2",
        custom_sessions_dir=tmp_path,
    )
    session = HypervisorSession(config=cfg, vnc_display=8, ws_port=6088)

    # 1. Without base image on disk, initialize raises FileNotFoundError
    with pytest.raises(FileNotFoundError) as exc_info:
        await session.initialize()
    assert "base_win10.qcow2" in str(exc_info.value)
    assert session.status.state == SessionState.FAILED

    # 2. When custom_base_image exists (even small mock), initialization succeeds
    mock_base = tmp_path / "mock_win10.qcow2"
    subprocess.run(
        ["qemu-img", "create", "-f", "qcow2", str(mock_base), "10M"],
        check=True,
        capture_output=True,
    )

    cfg2 = SessionConfig(
        session_id="win-fallback-02",
        os_profile=OSProfile.WINDOWS_10,
        custom_base_image=mock_base,
        custom_sessions_dir=tmp_path,
    )
    session2 = HypervisorSession(config=cfg2, vnc_display=9, ws_port=6089)
    await session2.initialize()

    assert session2.overlay_path.exists()
    assert session2.status.state == SessionState.INITIALIZING


def test_build_windows_script_execution(repo_root: Path):
    """Verify guest/build_windows.sh passes check-only and dry-run invocations."""
    script = repo_root / "guest" / "build_windows.sh"
    assert script.exists()

    # 1. Run check-only
    res_check = subprocess.run(
        [str(script), "--check-only"],
        capture_output=True,
        text=True,
        cwd=str(repo_root),
    )
    assert res_check.returncode == 0, f"Check-only failed: {res_check.stderr}"
    assert "verified successfully" in res_check.stdout

    # 2. Run dry-run
    res_dry = subprocess.run(
        [str(script), "--dry-run"],
        capture_output=True,
        text=True,
        cwd=str(repo_root),
    )
    assert res_dry.returncode == 0, f"Dry-run failed: {res_dry.stderr}"
    assert "qemu-system-x86_64" in res_dry.stdout
    assert "-machine q35" in res_dry.stdout
    assert "OptiPlex 7090" in res_dry.stdout
