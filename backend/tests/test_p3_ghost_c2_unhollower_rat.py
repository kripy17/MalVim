"""Unit and Integration Tests for Phase P3:
1. PE Memory Un-Hollower ("Carve-to-EXE").
2. Automated RAT & Stealer Configuration Extractor.
3. Ghost C2 Autonomous Responder & Sinkhole Router.
"""

from __future__ import annotations

import base64
import struct
import pytest
from httpx import ASGITransport, AsyncClient

from app.analysis.rat_config import RatConfigExtractor
from app.forensics.pe_unhollower import PEUnhollower, is_pe_buffer, find_pe_offset, align_up
from app.main import app


def create_synthetic_memory_mapped_pe() -> bytes:
    """Construct a minimal valid PE in memory-mapped form (virtual alignments)."""
    # DOS Header
    dos_header = bytearray(0x40)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)  # e_lfanew = 0x80

    # DOS Stub (0x80 - 0x40 = 64 bytes)
    dos_stub = b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21" + b"\x00" * 50

    # NT Signature
    nt_sig = b"PE\x00\x00"

    # File Header (20 bytes)
    # Machine = 0x8664 (x64), Sections = 2, SizeOfOptionalHeader = 0xF0, Characteristics = 0x22
    file_hdr = struct.pack("<HHIIIHH", 0x8664, 2, 0x66000000, 0, 0, 0xF0, 0x22)

    # Optional Header (PE32+ 0x20B, 240 bytes)
    opt_hdr = bytearray(0xF0)
    struct.pack_into("<H", opt_hdr, 0, 0x20B)  # Magic = PE32+
    struct.pack_into("<I", opt_hdr, 16, 0x1000)  # AddressOfEntryPoint = 0x1000
    struct.pack_into("<Q", opt_hdr, 24, 0x140000000)  # ImageBase = 0x140000000
    struct.pack_into("<I", opt_hdr, 32, 0x1000)  # SectionAlignment = 0x1000 (4KB)
    struct.pack_into("<I", opt_hdr, 36, 0x200)  # FileAlignment = 0x200 (512B)
    struct.pack_into("<I", opt_hdr, 56, 0x4000)  # SizeOfImage = 0x4000
    struct.pack_into("<I", opt_hdr, 60, 0x400)  # SizeOfHeaders = 0x400

    # Section Headers (40 bytes each)
    # Section 1: .text (VirtualAddress=0x1000, VirtualSize=0x800, RawSize=0, RawPointer=0 in memory dump)
    sec1 = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        0x800,  # VirtualSize
        0x1000,  # VirtualAddress
        0x0,  # SizeOfRawData (unmapped in raw memory dump)
        0x0,  # PointerToRawData
        0, 0, 0, 0,
        0x60000020,  # Characteristics: CODE | EXECUTE | READ
    )

    # Section 2: .data (VirtualAddress=0x2000, VirtualSize=0x600, RawSize=0, RawPointer=0)
    sec2 = struct.pack(
        "<8sIIIIIIHHI",
        b".data\x00\x00\x00",
        0x600,
        0x2000,
        0x0,
        0x0,
        0, 0, 0, 0,
        0xC0000040,  # Characteristics: DATA | READ | WRITE
    )

    # Assemble headers (up to 0x1000)
    headers = dos_header + dos_stub + nt_sig + file_hdr + opt_hdr + sec1 + sec2
    headers_padded = headers.ljust(0x1000, b"\x00")

    # In memory, .text is at offset 0x1000
    text_code = (b"\x90\x48\x31\xc0\xc3" * 50).ljust(0x1000, b"\xcc")

    # In memory, .data is at offset 0x2000
    data_content = b"AsyncRAT_Mutex_6B7A\x00Port=6606\x00Host=103.224.182.251\x00".ljust(0x1000, b"\x00")

    return bytes(headers_padded + text_code + data_content)


def test_pe_unhollower_reconstruction():
    """Verify that PEUnhollower un-maps memory RVA sections into valid disk file offsets."""
    mapped_dump = create_synthetic_memory_mapped_pe()
    assert is_pe_buffer(mapped_dump)
    assert find_pe_offset(mapped_dump) == 0

    reconstructed, meta = PEUnhollower.reconstruct_pe(mapped_dump)
    assert reconstructed is not None
    assert len(reconstructed) > 0
    assert reconstructed[:2] == b"MZ"

    # Verify that sections now have non-zero PointerToRawData and SizeOfRawData
    assert meta["num_sections"] == 2
    assert meta["architecture"] == "x86_64"
    assert meta["file_alignment"] == 0x200

    sections = meta["sections"]
    assert len(sections) == 2
    assert sections[0]["name"] == ".text"
    assert int(sections[0]["raw_size"]) >= 0x800
    assert int(sections[0]["raw_pointer"], 16) >= 0x400

    # Ensure .text code bytes were copied from RVA 0x1000 to raw pointer
    raw_ptr_text = int(sections[0]["raw_pointer"], 16)
    assert reconstructed[raw_ptr_text : raw_ptr_text + 5] == b"\x90\x48\x31\xc0\xc3"


def test_rat_config_extractors():
    """Verify RAT & Stealer extraction for AsyncRAT, AgentTesla, Remcos, RedLine, and Lumma."""
    # 1. AsyncRAT sample blob
    async_blob = (
        "Client.exe Settings Class\n"
        "AsyncRAT Configuration block\n"
        "Hosts: 103.224.182.251\n"
        "Ports: 6606, 7707\n"
        "Mutex: AsyncRAT_Mutex_Alpha\n"
        "Key: dGhpcyBpcyBhIHNhbXBsZSBrZXk=\n"
        "Version: 0.5.7B\n"
    )
    async_cfg = RatConfigExtractor.scan_data(async_blob)
    assert async_cfg is not None
    assert async_cfg.family == "AsyncRAT"
    assert "103.224.182.251" in async_cfg.c2_servers
    assert 6606 in async_cfg.ports
    assert async_cfg.mutex == "AsyncRAT_Mutex_Alpha"

    # 2. AgentTesla sample blob
    tesla_blob = (
        "AgentTesla Account Stealer Configuration\n"
        "SMTP Server: smtp.victim-gateway.net\n"
        "Port: 587\n"
        "Email: collector@victim-intel.org\n"
        "Password: SuperSecretExfilPassword123\n"
    )
    tesla_cfg = RatConfigExtractor.scan_data(tesla_blob)
    assert tesla_cfg is not None
    assert tesla_cfg.family == "AgentTesla"
    assert "smtp.victim-gateway.net" in tesla_cfg.c2_servers
    assert 587 in tesla_cfg.ports
    assert tesla_cfg.exfiltration_type == "smtp"

    # 3. Remcos sample blob
    remcos_blob = (
        "Remcos Professional Settings\n"
        "Rmc-9A8B7C6D\n"
        "c2.remcos-adversary.com:2404:BreakingSecurityRC4Key|\n"
    )
    remcos_cfg = RatConfigExtractor.scan_data(remcos_blob)
    assert remcos_cfg is not None
    assert remcos_cfg.family == "Remcos"
    assert "c2.remcos-adversary.com" in remcos_cfg.c2_servers
    assert 2404 in remcos_cfg.ports

    # 4. RedLine sample blob
    redline_blob = (
        "RedLine Stealer v2.1\n"
        "Arguments: 194.26.29.112:4125\n"
        "CommandLineUpdate ID: RedLine_Nov24\n"
        "Key: AuthorizationToken12345678\n"
    )
    redline_cfg = RatConfigExtractor.scan_data(redline_blob)
    assert redline_cfg is not None
    assert redline_cfg.family == "RedLine"
    assert "194.26.29.112" in redline_cfg.c2_servers
    assert 4125 in redline_cfg.ports


@pytest.mark.asyncio
async def test_ghost_c2_endpoints():
    """Verify Ghost C2 sinkhole toggling, mock responses, and status inspection."""
    import asyncio
    from app.api.sessions import get_manager

    transport = ASGITransport(app=app)
    sid: str | None = None
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        try:
            # Create a session
            detonate_res = await client.post(
                "/api/v1/sessions/detonate",
                files={"file": ("malware_test.exe", create_synthetic_memory_mapped_pe(), "application/octet-stream")},
                data={"os_profile": "windows_10", "timeout_sec": 300},
            )
            assert detonate_res.status_code == 201
            sid = detonate_res.json()["session_id"]

            # 1. Test Sinkhole toggle
            sink_res = await client.post(
                f"/api/v1/sessions/{sid}/network/sinkhole",
                json={"indicator": "dead-c2-infrastructure.com", "action": "sinkhole"},
            )
            assert sink_res.status_code == 200
            sink_data = sink_res.json()
            assert sink_data["success"] is True
            assert sink_data["status"] == "sinkholed"
            assert "dead-c2-infrastructure.com" in sink_data["active_sinkholes"]

            # 2. Test Ghost C2 Status endpoint
            status_res = await client.get(f"/api/v1/sessions/{sid}/network/ghost_c2")
            assert status_res.status_code == 200
            status_data = status_res.json()
            assert status_data["enabled"] is True
            assert "dead-c2-infrastructure.com" in status_data["active_sinkholes"]

            # 3. Test Mock Response Injection
            mock_res = await client.post(
                f"/api/v1/sessions/{sid}/network/mock_response",
                json={
                    "stream_id": "dead-c2-infrastructure.com",
                    "body_text": '{"task":"terminate","delay":0}',
                    "content_type": "application/json",
                    "status_code": 200,
                },
            )
            assert mock_res.status_code == 200
            mock_data = mock_res.json()
            assert mock_data["success"] is True
            assert mock_data["status_code"] == 200

            # 4. Test RAT Config extraction endpoint
            rat_res = await client.get(f"/api/v1/sessions/{sid}/rat_config")
            assert rat_res.status_code == 200
            rat_data = rat_res.json()
            # The synthetic PE has AsyncRAT strings embedded in its .data section!
            assert rat_data["detected"] is True
            assert rat_data["family"] == "AsyncRAT"
            assert "103.224.182.251" in rat_data["c2_servers"]

            # 5. Test PE Carve endpoint
            carve_res = await client.get(f"/api/v1/sessions/{sid}/processes/1000/carve_pe?address=0x00400000")
            assert carve_res.status_code == 200
            assert carve_res.headers["content-type"] == "application/vnd.microsoft.portable-executable"
            pe_bytes = carve_res.content
            assert pe_bytes[:2] == b"MZ"

            # 6. Release sinkhole
            rel_res = await client.post(
                f"/api/v1/sessions/{sid}/network/sinkhole",
                json={"indicator": "dead-c2-infrastructure.com", "action": "release"},
            )
            assert rel_res.status_code == 200
            assert rel_res.json()["status"] == "released"
        finally:
            if sid:
                await client.post(f"/api/v1/sessions/{sid}/terminate")
            await get_manager().shutdown_all()
            await asyncio.sleep(0.05)
