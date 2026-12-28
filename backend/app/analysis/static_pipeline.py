"""MalVim Pre-Detonation Static Analysis Pipeline.

Analyzes sample binaries prior to VM execution:
1. Computes cryptographic hashes (MD5, SHA1, SHA256) and binary architecture.
2. Runs native YARA rule inspection with graceful fallback.
3. Executes pure-Python RAT configuration decoders (Remcos, AsyncRAT, RedLine, Cobalt Strike, Agent Tesla).
4. Determines initial pre-detonation threat classification.
"""

from __future__ import annotations

import hashlib
import logging
import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .capa_engine import CapaAnalysisResult, analyze_binary
from .decoders.manager import run_family_decoders
from .similarity import (
    SimilarityHashes,
    compute_imphash,
    compute_ssdeep,
    compute_tlsh,
)

logger = logging.getLogger("malvim.analysis.static_pipeline")

try:
    import yara  # type: ignore[import-untyped]
    _YARA_AVAILABLE = True
except ImportError:
    _YARA_AVAILABLE = False
    logger.warning("yara-python not installed; static pipeline using regex/byte fallback")


@dataclass
class StaticAnalysisResult:
    """Pre-detonation static analysis findings."""

    name: str
    size_bytes: int
    hashes: dict[str, str]  # md5, sha1, sha256
    mime_type: str
    architecture: str
    matched_rules: list[dict[str, Any]] = field(default_factory=list)
    extracted_configs: list[dict[str, Any]] = field(default_factory=list)
    initial_risk: str = "clean"  # clean, suspicious, malicious
    tags: list[str] = field(default_factory=list)
    capa_results: CapaAnalysisResult | None = None
    obfuscated_strings: list[dict[str, Any]] = field(default_factory=list)
    similarity_hashes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if self.capa_results:
            d["capa_results"] = (
                self.capa_results.to_dict()
                if hasattr(self.capa_results, "to_dict")
                else self.capa_results
            )
        return d


def detect_architecture(data: bytes, filename: str = "") -> tuple[str, str]:
    """Detect binary architecture and MIME type from raw magic bytes and filename."""
    if len(data) < 4:
        return "Unknown / Empty", "application/octet-stream"

    ext = ("." + filename.split(".")[-1].lower()) if "." in filename else ""

    # ELF detection
    if data[:4] == b"\x7fELF":
        bitness = "64-bit" if len(data) > 4 and data[4] == 2 else "32-bit"
        endian = "LSB" if len(data) > 5 and data[5] == 1 else "MSB"
        machine_name = "x86_64"
        if len(data) >= 20:
            machine = struct.unpack("<H" if endian == "LSB" else ">H", data[18:20])[0]
            machine_map = {
                0x03: "x86",
                0x3E: "x86_64",
                0x28: "ARM",
                0xB7: "AArch64",
                0xF3: "RISC-V",
                0x08: "MIPS",
            }
            machine_name = machine_map.get(machine, f"Machine_{machine:#x}")
        return f"ELF {bitness} {endian} ({machine_name})", "application/x-executable"

    # Windows PE detection
    if data[:2] == b"MZ" and len(data) >= 0x40:
        pe_offset = struct.unpack("<I", data[0x3C:0x40])[0]
        if len(data) >= pe_offset + 6 and data[pe_offset : pe_offset + 4] == b"PE\x00\x00":
            machine = struct.unpack("<H", data[pe_offset + 4 : pe_offset + 6])[0]
            arch = "x86_64 (PE32+)" if machine == 0x8664 else "x86 (PE32)"
            return f"Windows PE {arch}", "application/vnd.microsoft.portable-executable"

    # PDF Document
    if data[:5] == b"%PDF-":
        return "PDF Document", "application/pdf"

    # Windows Shortcut (MS-SHLLINK)
    if (len(data) >= 76 and struct.unpack_from("<I", data, 0)[0] == 76 and data[4:20] == b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46") or ext == ".lnk":
        return "Windows Shortcut (MS-SHLLINK)", "application/x-ms-shortcut"

    # Microsoft OLE Compound File / Outlook Message
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        if ext == ".msg":
            return "Outlook Message (OLE CFBF)", "application/vnd.ms-outlook"
        return "Microsoft Office OLE2 Document", "application/x-ole-storage"

    # Rich Text Format (RTF)
    if data[:5] == b"{\\rtf":
        return "Rich Text Format (RTF)", "application/rtf"

    # 7-Zip Archive
    if data[:6] == b"7z\xbc\xaf\x27\x1c" or ext == ".7z":
        return "7-Zip Archive", "application/x-7z-compressed"

    # RAR Archive
    if data[:7] == b"Rar!\x1a\x07\x00" or data[:8] == b"Rar!\x1a\x07\x01\x00" or ext == ".rar":
        return "RAR Archive", "application/vnd.rar"

    # Optical Disc Image (ISO 9660)
    for offset in (0x8000, 0x8800, 0x9000):
        if len(data) >= offset + 5 and data[offset : offset + 5] == b"CD001":
            return "Optical Disc Image (ISO 9660)", "application/x-iso9660-image"
    if ext in (".iso", ".img"):
        return "Optical Disc Image (ISO 9660)", "application/x-iso9660-image"

    # Virtual Hard Disk (VHD)
    if data[:8] == b"conectix" or ext == ".vhd":
        return "Virtual Hard Disk (VHD)", "application/x-vhd"

    # ZIP / Office OpenXML
    if data[:4] == b"PK\x03\x04":
        if ext in (".docx", ".docm", ".xlsx", ".xlsm", ".pptm"):
            return "Microsoft Office OpenXML Document", "application/vnd.openxmlformats-officedocument"
        return "ZIP Archive", "application/zip"

    # Email RFC 822 / MIME
    if ext == ".eml" or (b"From:" in data[:512] and (b"Received:" in data[:1024] or b"Subject:" in data[:1024])):
        return "Email Message (RFC 822 / MIME)", "message/rfc822"

    # Script / Shell Shebang
    if data[:2] == b"#!":
        first_line = data[:64].split(b"\n")[0].decode("ascii", errors="replace")
        return f"Script ({first_line})", "text/x-shellscript"

    return "Data / Binary blob", "application/octet-stream"


def scan_yara_rules(data: bytes, rules_dir: Path | None = None) -> list[dict[str, Any]]:
    """Scan data using YARA rules located in the rules directory."""
    dir_path = rules_dir or (Path(__file__).parent / "rules")
    matches: list[dict[str, Any]] = []

    if _YARA_AVAILABLE and dir_path.is_dir():
        rule_files = {p.stem: str(p.resolve()) for p in dir_path.glob("*.yar")}
        if rule_files:
            try:
                compiled = yara.compile(filepaths=rule_files)
                yara_matches = compiled.match(data=data)
                for ym in yara_matches:
                    meta = dict(ym.meta) if ym.meta else {}
                    matches.append({
                        "rule": ym.rule,
                        "tags": list(ym.tags),
                        "meta": meta,
                        "severity": meta.get("severity", "medium"),
                        "mitre_technique": meta.get("mitre_technique"),
                    })
                return matches
            except Exception as err:
                logger.warning("YARA compilation/match error: %s", err)

    # Fallback pattern scanning if yara is unavailable or fails
    if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in data:
        matches.append({
            "rule": "EICAR_Standard_Antivirus_Test_File",
            "tags": ["eicar", "test"],
            "meta": {"severity": "high", "description": "Standard EICAR test string"},
            "severity": "high",
            "mitre_technique": "T1059",
        })

    if b"/bin/sh" in data or b"/bin/bash" in data or b"rm -rf" in data:
        matches.append({
            "rule": "Suspicious_Script_Commands",
            "tags": ["shell", "script"],
            "meta": {"severity": "medium"},
            "severity": "medium",
            "mitre_technique": "T1059.004",
        })

    return matches


def analyze_sample(
    sample_target: Path | str | bytes,
    rules_dir: Path | None = None,
    filename: str | None = None,
) -> StaticAnalysisResult:
    """Execute complete static analysis pipeline on a target sample path or raw bytes."""
    if isinstance(sample_target, bytes):
        data = sample_target
        name = filename or "sample.bin"
    else:
        path = Path(sample_target)
        if not path.exists():
            raise FileNotFoundError(f"Sample not found: {path}")
        data = path.read_bytes()
        name = filename or path.name

    size = len(data)

    hashes = {
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }

    imphash = compute_imphash(data)
    ssdeep_val = compute_ssdeep(data)
    tlsh_val = compute_tlsh(data)

    if imphash:
        hashes["imphash"] = imphash
    if ssdeep_val:
        hashes["ssdeep"] = ssdeep_val
    if tlsh_val:
        hashes["tlsh"] = tlsh_val

    similarity_hashes = SimilarityHashes(
        imphash=imphash,
        ssdeep=ssdeep_val,
        tlsh=tlsh_val,
    ).to_dict()

    architecture, mime_type = detect_architecture(data, filename=name)

    # 1. Run YARA scan
    matched_rules = scan_yara_rules(data, rules_dir=rules_dir)

    # 2. Run RAT configuration decoders
    metadata = {"filename": name, "hashes": hashes}
    extracted_configs = run_family_decoders(data, metadata=metadata)

    # 3. Run Mandiant capa capability detection
    capa_results = analyze_binary(data, filename=name)

    # 4. Determine initial risk and tags
    tags: list[str] = []
    initial_risk = "clean"

    for r in matched_rules:
        tech = r.get("mitre_technique")
        if tech:
            tags.append(tech)
        sev = r.get("severity", "info").lower()
        if sev in ("high", "critical") or r.get("meta", {}).get("verdict_impact") == "authoritative":
            initial_risk = "malicious"
        elif sev == "medium" and initial_risk != "malicious":
            initial_risk = "suspicious"

    if extracted_configs:
        initial_risk = "malicious"
        for cfg in extracted_configs:
            family = cfg.get("family", "UnknownRAT")
            tags.append(f"malware:{family.lower()}")
            tags.append("T1071.001")

    for cap in capa_results.capabilities:
        tags.extend(cap.attack_ids)
        if any(ns in cap.namespace for ns in ("anti-analysis", "execution", "credential-access", "impact")):
            if initial_risk == "clean":
                initial_risk = "suspicious"
        if any(ns in cap.namespace for ns in ("impact/ransomware", "execution/injection", "credential-access")):
            initial_risk = "malicious"

    # 5. Extract obfuscated strings (FLOSS stack strings & XOR loops)
    obfuscated_strings = []
    try:
        from .floss_engine import FlossStringExtractor
        obfuscated_strings = FlossStringExtractor.extract_all(data)
        if obfuscated_strings:
            tags.append("obfuscated-strings")
    except Exception as exc:
        logger.debug("FLOSS string extraction error: %s", exc)

    return StaticAnalysisResult(
        name=name,
        size_bytes=size,
        hashes=hashes,
        mime_type=mime_type,
        architecture=architecture,
        matched_rules=matched_rules,
        extracted_configs=extracted_configs,
        initial_risk=initial_risk,
        tags=list(set(tags)),
        capa_results=capa_results,
        obfuscated_strings=obfuscated_strings,
        similarity_hashes=similarity_hashes,
    )
