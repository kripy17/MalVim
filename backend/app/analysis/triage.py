"""OpenWare Sub-Second Pre-Flight Static Triage Engine.

Delivers instant (<50ms) pre-detonation intelligence before hypervisor boot completes:
1. Fast cryptographic hashing (MD5, SHA1, SHA256) & binary magic byte architecture detection.
2. High-speed ASCII & UTF-16LE string extraction and pattern matching for URLs, IPv4, and crypto addresses.
3. Rapid Capa capability rule triage and pure-Python RAT configuration extraction.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .archive_extractor import ArchiveExtractor
from .document_triager import triage_document
from .email_parser import parse_email_bytes
from .lnk_parser import parse_lnk_bytes
from .phishing import scan_landing_page
from .static_pipeline import StaticAnalysisResult, analyze_sample, detect_architecture

logger = logging.getLogger("openware.analysis.triage")

# Precompiled regex patterns for high-speed string scanning
RE_ASCII_STRINGS = re.compile(rb"[\x20-\x7e]{5,}")
RE_UTF16_STRINGS = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
RE_URLS = re.compile(r"https?://[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;%=]+", re.IGNORECASE)
RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b")
RE_BITCOIN = re.compile(r"\b(?:1[a-km-zA-HJ-NP-Z1-9]{25,34}|3[a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59})\b")
RE_ETHEREUM = re.compile(r"\b0x[a-fA-F0-9]{40}\b")

SUSPICIOUS_KEYWORD_PATTERNS = [
    "virtualalloc",
    "writeprocessmemory",
    "createremotethread",
    "ntunmapviewofsection",
    "queueuserapc",
    "setwindowshookex",
    "powershell",
    "cmd.exe",
    "downloadstring",
    "downloadfile",
    "wscript.shell",
    "rundll32",
    "reg add",
    "schtasks",
    "vssadmin",
    "certutil",
    "curl",
    "wget",
    "/dev/tcp",
    "base64",
]


@dataclass
class PreflightTriageReport:
    """Consolidated sub-second pre-detonation static triage findings."""

    sample_name: str
    size_bytes: int
    hashes: dict[str, str]
    mime_type: str
    architecture: str
    initial_risk: str
    tags: list[str]
    matched_rules: list[dict[str, Any]]
    extracted_configs: list[dict[str, Any]]
    capa_findings: dict[str, Any] | None
    strings_summary: dict[str, Any]
    duration_ms: float
    obfuscated_strings: list[dict[str, Any]] = field(default_factory=list)
    email_findings: dict[str, Any] | None = None
    archive_findings: dict[str, Any] | None = None
    lnk_findings: dict[str, Any] | None = None
    document_findings: dict[str, Any] | None = None
    phishing_findings: dict[str, Any] | None = None
    static_result: StaticAnalysisResult | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if self.static_result:
            d["static_result"] = self.static_result.to_dict()
        return d


class PreflightTriageEngine:
    """Executes sub-second synchronous pre-flight triage over uploaded malware samples."""

    @classmethod
    def extract_strings_intelligence(cls, content: bytes) -> dict[str, Any]:
        """Fast regex extraction of ASCII/UTF-16 strings, network IOCs, and crypto wallets."""
        # 1. Extract ASCII and UTF-16LE candidate strings (limited to first 2MB for speed)
        slice_bytes = content[: 2 * 1024 * 1024]
        ascii_matches = [m.decode("ascii", errors="ignore") for m in RE_ASCII_STRINGS.findall(slice_bytes)]
        utf16_matches = [m.decode("utf-16le", errors="ignore") for m in RE_UTF16_STRINGS.findall(slice_bytes)]
        all_strings = ascii_matches + utf16_matches

        urls: set[str] = set()
        ips: set[str] = set()
        crypto_addresses: set[str] = set()
        suspicious_keywords: set[str] = set()

        for s in all_strings:
            s_lower = s.lower()

            # URLs
            for url in RE_URLS.findall(s):
                if len(url) <= 256:
                    urls.add(url)

            # IPv4
            for ip in RE_IPV4.findall(s):
                try:
                    ip_obj = ipaddress.ip_address(ip)
                    # Filter out loopback or multicast
                    if not ip_obj.is_multicast:
                        ips.add(ip)
                except ValueError:
                    pass

            # Crypto addresses
            for btc in RE_BITCOIN.findall(s):
                crypto_addresses.add(btc)
            for eth in RE_ETHEREUM.findall(s):
                crypto_addresses.add(eth)

            # Suspicious keywords
            for kw in SUSPICIOUS_KEYWORD_PATTERNS:
                if kw in s_lower:
                    suspicious_keywords.add(kw)

        return {
            "total_strings_extracted": len(all_strings),
            "urls": sorted(list(urls))[:50],
            "ips": sorted(list(ips))[:50],
            "crypto_addresses": sorted(list(crypto_addresses))[:20],
            "suspicious_keywords": sorted(list(suspicious_keywords)),
        }

    @classmethod
    def triage_sample(
        cls,
        target: Path | str | bytes,
        filename: str = "sample.bin",
    ) -> PreflightTriageReport:
        """Run complete pre-flight static triage in <50ms."""
        t0 = time.perf_counter()

        if isinstance(target, (str, Path)):
            path_obj = Path(target)
            content = path_obj.read_bytes()
            if filename == "sample.bin":
                filename = path_obj.name
        else:
            content = target

        # 1. Hashes & Architecture
        size_bytes = len(content)
        hashes = {
            "md5": hashlib.md5(content, usedforsecurity=False).hexdigest(),
            "sha1": hashlib.sha1(content, usedforsecurity=False).hexdigest(),
            "sha256": hashlib.sha256(content).hexdigest(),
        }
        architecture, mime_type = detect_architecture(content, filename=filename)

        # 2. Fast Strings Intelligence
        strings_intel = cls.extract_strings_intelligence(content)

        # 3. YARA & Mandiant Capa Static Analysis
        static_result = analyze_sample(content, filename=filename)

        # 4. Complex File & Threat Harness Triage (Email, Archive, LNK, Document, Phishing)
        email_findings = None
        archive_findings = None
        lnk_findings = None
        document_findings = None
        phishing_findings = None

        ext = ("." + filename.split(".")[-1].lower()) if "." in filename else ""

        # Email threat check
        if mime_type.startswith("message/") or ext in (".eml", ".msg") or content.startswith(b"From:"):
            try:
                eml_res = parse_email_bytes(content, filename=filename)
                email_findings = eml_res.to_dict()
                tags_to_add = eml_res.threat_tags + eml_res.mitre_techniques
            except Exception as e_err:
                logger.debug("Preflight email triage error: %s", e_err)
                tags_to_add = []
            for t in tags_to_add:
                if t not in static_result.tags:
                    static_result.tags.append(t)
            if email_findings and email_findings.get("risk") == "malicious":
                static_result.initial_risk = "malicious"
            elif email_findings and email_findings.get("risk") == "suspicious" and static_result.initial_risk != "malicious":
                static_result.initial_risk = "suspicious"

        # Archive & Container check
        if (
            mime_type in ("application/zip", "application/x-7z-compressed", "application/vnd.rar", "application/x-iso9660-image", "application/x-vhd")
            or ext in (".zip", ".7z", ".rar", ".iso", ".img", ".vhd", ".tar", ".gz")
        ):
            try:
                arch_res = ArchiveExtractor.unpack(content, filename=filename)
                archive_findings = arch_res.to_dict()
                for t in arch_res.threat_tags + arch_res.mitre_techniques:
                    if t not in static_result.tags:
                        static_result.tags.append(t)
                if "Container.MOTWEvasion" in arch_res.threat_tags or any(f.get("is_executable") for f in arch_res.files):
                    if static_result.initial_risk != "malicious":
                        static_result.initial_risk = "malicious" if "Container.MOTWEvasion" in arch_res.threat_tags else "suspicious"
            except Exception as a_err:
                logger.debug("Preflight archive triage error: %s", a_err)

        # LNK Shortcut check
        if mime_type == "application/x-ms-shortcut" or ext == ".lnk":
            try:
                lnk_res = parse_lnk_bytes(content)
                lnk_findings = lnk_res.to_dict()
                for t in lnk_res.threat_tags + lnk_res.mitre_techniques:
                    if t not in static_result.tags:
                        static_result.tags.append(t)
                if lnk_res.is_suspicious:
                    static_result.initial_risk = "malicious" if lnk_res.score >= 50 else "suspicious"
            except Exception as l_err:
                logger.debug("Preflight LNK triage error: %s", l_err)

        # Document / Script check
        if (
            mime_type in ("application/pdf", "application/rtf", "application/vnd.openxmlformats-officedocument", "application/x-ole-storage")
            or ext in (".pdf", ".rtf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".pptm", ".hta", ".js", ".vbs", ".wsf")
        ):
            try:
                doc_res = triage_document(content, filename=filename)
                if doc_res.doc_type != "unknown":
                    document_findings = doc_res.to_dict()
                    for t in doc_res.threat_tags + doc_res.mitre_techniques:
                        if t not in static_result.tags:
                            static_result.tags.append(t)
                    if doc_res.risk == "malicious":
                        static_result.initial_risk = "malicious"
                    elif doc_res.risk == "suspicious" and static_result.initial_risk != "malicious":
                        static_result.initial_risk = "suspicious"
            except Exception as d_err:
                logger.debug("Preflight document triage error: %s", d_err)

        # HTML / Phishing check
        if ext in (".html", ".htm") or b"<html" in content[:1024].lower() or b"<!doctype html" in content[:1024].lower():
            try:
                phish_res = scan_landing_page(content, target_url=f"http://local-scan/{filename}")
                phishing_findings = phish_res.to_dict()
                for t in phish_res.threat_tags + phish_res.mitre_techniques:
                    if t not in static_result.tags:
                        static_result.tags.append(t)
                if phish_res.is_phishing:
                    static_result.initial_risk = "malicious" if phish_res.score >= 50 else "suspicious"
            except Exception as p_err:
                logger.debug("Preflight phishing triage error: %s", p_err)

        # 5. Synthesize Risk & Tags
        initial_risk = static_result.initial_risk
        tags = list(set(static_result.tags))

        if strings_intel["urls"]:
            if "network:c2_candidates" not in tags:
                tags.append("network:c2_candidates")
        if strings_intel["crypto_addresses"]:
            if "financial:crypto_stealer" not in tags:
                tags.append("financial:crypto_stealer")
        if len(strings_intel["suspicious_keywords"]) >= 3 and initial_risk == "clean":
            initial_risk = "suspicious"

        obfuscated_strings = getattr(static_result, "obfuscated_strings", [])
        strings_intel["obfuscated_strings"] = obfuscated_strings
        if obfuscated_strings and "obfuscated-strings" not in tags:
            tags.append("obfuscated-strings")

        capa_dict = static_result.capa_results.to_dict() if static_result.capa_results else None
        duration_ms = round((time.perf_counter() - t0) * 1000, 2)

        return PreflightTriageReport(
            sample_name=filename,
            size_bytes=size_bytes,
            hashes=hashes,
            mime_type=mime_type,
            architecture=architecture,
            initial_risk=initial_risk,
            tags=tags,
            matched_rules=static_result.matched_rules,
            extracted_configs=static_result.extracted_configs,
            capa_findings=capa_dict,
            strings_summary=strings_intel,
            duration_ms=duration_ms,
            obfuscated_strings=obfuscated_strings,
            email_findings=email_findings,
            archive_findings=archive_findings,
            lnk_findings=lnk_findings,
            document_findings=document_findings,
            phishing_findings=phishing_findings,
            static_result=static_result,
        )
