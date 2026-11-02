"""Unit Tests for MalVim Pre-Detonation Static Pipeline."""

import hashlib
import tempfile
from pathlib import Path

import pytest
from app.analysis.decoders.manager import run_family_decoders
from app.analysis.static_pipeline import (
    analyze_sample,
    detect_architecture,
    scan_yara_rules,
)

EICAR_STRING = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def test_detect_architecture_elf_pe_script():
    """Verify binary architecture and MIME identification from magic headers."""
    # 1. 64-bit ELF
    elf64 = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 10 + b"\x3e\x00" + b"\x00" * 20
    arch, mime = detect_architecture(elf64)
    assert "ELF 64-bit" in arch
    assert "x86_64" in arch
    assert mime == "application/x-executable"

    # 2. Windows PE
    pe_header = bytearray(b"MZ" + b"\x00" * 0x3A + b"\x40\x00\x00\x00")
    pe_header.extend(b"PE\x00\x00\x64\x86" + b"\x00" * 20)
    arch, mime = detect_architecture(bytes(pe_header))
    assert "Windows PE" in arch
    assert "x86_64" in arch

    # 3. Shell script
    script = b"#!/bin/bash\necho 'hello'\n"
    arch, mime = detect_architecture(script)
    assert "Script" in arch
    assert mime == "text/x-shellscript"


def test_yara_eicar_match():
    """Verify YARA rules detect EICAR antivirus test payload."""
    matches = scan_yara_rules(EICAR_STRING)
    assert len(matches) >= 1
    match_names = [m["rule"] for m in matches]
    assert "EICAR_Standard_Antivirus_Test_File" in match_names
    assert matches[0]["severity"] == "high"


def test_complete_static_analysis_pipeline():
    """Verify complete static analysis pipeline on temporary test file."""
    with tempfile.NamedTemporaryFile(suffix=".elf", delete=False) as tmp:
        tmp.write(EICAR_STRING)
        tmp_path = Path(tmp.name)

    try:
        res = analyze_sample(tmp_path)
        assert res.size_bytes == len(EICAR_STRING)
        assert res.hashes["sha256"] == hashlib.sha256(EICAR_STRING).hexdigest()
        assert res.hashes["md5"] == hashlib.md5(EICAR_STRING).hexdigest()
        assert res.initial_risk == "malicious"
        assert len(res.matched_rules) >= 1
    finally:
        tmp_path.unlink(missing_ok=True)


def test_rat_decoders_execution():
    """Verify family decoders execute cleanly without throwing unhandled exceptions."""
    dummy_payload = b"\x00" * 1024
    results = run_family_decoders(dummy_payload, metadata={"filename": "test.bin"})
    # Non-matching binary should return empty list (no false guessing)
    assert isinstance(results, list)
    assert len(results) == 0
