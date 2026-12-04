"""Wave 35 Tests: Anti-sandbox 9p unmount cloaking, cidata_ubuntu.iso seed & NetworkTrafficDeck host parsing."""

from __future__ import annotations

from pathlib import Path


def test_agent_launcher_unmounts_9p_guest_share_and_runs_local_agent() -> None:
    """Verify agent_launcher.sh copies agent.py locally, unmounts /mnt/guest, and cloaks 9p share."""
    root = Path(__file__).resolve().parents[2]
    launcher = (root / "guest" / "agent_launcher.sh").read_text(encoding="utf-8")

    assert "cp -f /mnt/guest/agent.py /usr/local/bin/agent.py.tmp" in launcher
    assert "umount /mnt/guest" in launcher
    assert "rmdir /mnt/guest" in launcher
    assert 'AGENT_SCRIPT="/usr/local/bin/agent.py"' in launcher
    assert '"/mnt/guest/agent.py"' not in launcher
    assert "DEF_IF=" in launcher


def test_cidata_ubuntu_iso_contains_ssh_and_unmount_rules() -> None:
    """Verify guest/images/cidata_ubuntu.iso exists, is a valid ISO9660 image, and includes ssh_pwauth + unmount."""
    root = Path(__file__).resolve().parents[2]
    iso_path = root / "guest" / "images" / "cidata_ubuntu.iso"
    assert iso_path.exists()
    data = iso_path.read_bytes()
    assert len(data) > 10240
    # ISO9660 primary volume descriptor magic at sector 16 (offset 32768 + 1)
    assert data[32769:32774] == b"CD001"
    assert b"ssh_pwauth: true" in data
    assert b"malvim-agent.service" in data
    assert b"PermitRootLogin yes" in data
    assert b"umount /mnt/guest" in data
    assert b"/usr/local/bin/agent.py" in data


def test_network_traffic_deck_extract_sink_host_logic() -> None:
    """Verify NetworkTrafficDeck parses host/IP cleanly instead of showing 'GET' in HOST / SNI."""
    root = Path(__file__).resolve().parents[2]
    deck_src = (root / "frontend" / "src" / "deck" / "middle" / "NetworkTrafficDeck.tsx").read_text(
        encoding="utf-8"
    )
    assert "export function extractSinkHost" in deck_src
    assert "s.headers?.host || s.headers?.Host" in deck_src
    assert "isPivotableHost" in deck_src
    assert "hostInfo.pivotType && hostInfo.pivotValue" in deck_src
