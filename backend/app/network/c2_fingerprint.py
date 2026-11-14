"""MalVim C2 Framework Fingerprint Engine (Milestone v1.9 / Master Phase 13).

Identifies signatures of popular adversary C2 frameworks:
- Cobalt Strike: Checksum 8-bit URI (sum % 256 in (92, 93)), Malleable C2 paths/cookies
- Metasploit / Meterpreter: Reverse HTTP 8-bit checksums (sum % 256 == 92)
- Havoc: DEMON magic marker (0x44454d4f4e) and session packet framing
- Sliver: Procedural static asset paths (.woff/.png) with embedded sessions
- Mythic: UUID-prefixed base64 agent messages and standard API endpoints
"""

from __future__ import annotations

import base64
import logging
import re
from dataclasses import asdict, dataclass, field
from typing import Any

logger = logging.getLogger("malvim.network.c2_fingerprint")

# Known Malleable C2 paths for Cobalt Strike
COBALT_STRIKE_MALLEABLE_PATHS = (
    "/submit.php",
    "/updates.rss",
    "/visit.js",
    "/match",
    "/push",
    "/include/template/default.css",
    "/pixel.gif",
    "/en_us/all.js",
    "/ca/en/index.html",
)

# Known Mythic endpoints
MYTHIC_ENDPOINTS = (
    "/api/v1.4/agent_message",
    "/api/v1.0/agent_message",
    "/agent_message",
)


@dataclass
class C2FingerprintResult:
    """Detection verdict identifying a specific adversary C2 framework."""

    framework: str  # "Cobalt Strike", "Metasploit Meterpreter", "Havoc C2", "Sliver C2", "Mythic C2"
    confidence: float  # 0.0 to 1.0
    technique_id: str  # T1071.001, T1573
    matched_indicators: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def check_8bit_checksum(uri_path: str) -> tuple[bool, int, str]:
    """Calculate 8-bit checksum used by Metasploit (92) and Cobalt Strike (92=x86, 93=x64)."""
    clean_uri = uri_path.split("?")[0].lstrip("/")
    if not clean_uri or len(clean_uri) > 16:
        return False, 0, ""

    c_sum = sum(ord(c) for c in clean_uri) % 256
    if c_sum == 92:
        return True, c_sum, "x86 Stager Checksum (92)"
    elif c_sum == 93:
        return True, c_sum, "x64 Stager Checksum (93)"
    return False, c_sum, ""


def fingerprint_c2_request(
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes = b"",
) -> C2FingerprintResult | None:
    """Analyze HTTP/HTTPS request for C2 framework heuristics."""
    clean_path = path.split("?")[0]
    headers_lower = {k.lower(): v for k, v in headers.items()}
    user_agent = headers_lower.get("user-agent", "")
    cookie = headers_lower.get("cookie", "")

    # 1. Havoc C2 Detection
    # Magic header: 0x44454d4f4e ('DEMON') in body or header
    if b"\x44\x45\x4d\x4f\x4e" in body[:16] or b"DEMON" in body[:16]:
        return C2FingerprintResult(
            framework="Havoc C2",
            confidence=0.95,
            technique_id="T1071.001",
            matched_indicators=["DEMON magic marker in agent packet header", f"Path: {path}"],
            details={"magic": "0x44454d4f4e", "agent_packet_length": len(body)},
        )

    if "demon-session" in headers_lower or "havoc-agent" in headers_lower or clean_path in ("/gate.php", "/api/data", "/daemon") and body.startswith(b"\x00\x00"):
        return C2FingerprintResult(
            framework="Havoc C2",
            confidence=0.85,
            technique_id="T1071.001",
            matched_indicators=["Havoc session headers or gate endpoint with binary framing"],
            details={"headers": headers_lower, "path": path},
        )

    # 2. Mythic C2 Detection
    # Payload starts with a 36-character UUID prefix followed by base64 or JSON
    if any(clean_path.startswith(ep) for ep in MYTHIC_ENDPOINTS):
        return C2FingerprintResult(
            framework="Mythic C2",
            confidence=0.90,
            technique_id="T1071.001",
            matched_indicators=[f"Mythic agent message endpoint: {clean_path}"],
            details={"path": path},
        )

    if len(body) > 36:
        uuid_candidate = body[:36].decode("ascii", errors="ignore")
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", uuid_candidate):
            return C2FingerprintResult(
                framework="Mythic C2",
                confidence=0.92,
                technique_id="T1071.001",
                matched_indicators=["36-byte UUID agent prefix framing in message payload"],
                details={"uuid": uuid_candidate},
            )

    # 3. Cobalt Strike Detection
    is_cs_sum, c_sum, sum_desc = check_8bit_checksum(path)
    if is_cs_sum:
        # Check if 4 alphanumeric characters (classic stager URI)
        pure_uri = clean_path.lstrip("/")
        if len(pure_uri) == 4 and pure_uri.isalnum():
            arch = "x86" if c_sum == 92 else "x64"
            return C2FingerprintResult(
                framework="Cobalt Strike",
                confidence=0.90,
                technique_id="T1071.001",
                matched_indicators=[
                    f"Cobalt Strike {arch} Stager Checksum URI (sum % 256 == {c_sum})",
                    f"URI: {clean_path}",
                ],
                details={"checksum": c_sum, "arch": arch, "uri": clean_path},
            )

    # Check Malleable C2 indicators
    for mal_path in COBALT_STRIKE_MALLEABLE_PATHS:
        if clean_path == mal_path:
            indicators = [f"Malleable C2 path pattern: {mal_path}"]
            if "cookie" in headers_lower and any(k in cookie for k in ("__cfduid", "USERID")):
                indicators.append("Malleable C2 cookie metadata wrapper")
            return C2FingerprintResult(
                framework="Cobalt Strike",
                confidence=0.80,
                technique_id="T1071.001",
                matched_indicators=indicators,
                details={"malleable_path": mal_path, "cookie": cookie[:50]},
            )

    # 4. Metasploit / Meterpreter Detection
    if is_cs_sum and c_sum == 92:
        # If user-agent matches MSIE 6.0 or generic default
        if "msie 6.0" in user_agent.lower() or not user_agent or user_agent == "Mozilla/4.0":
            return C2FingerprintResult(
                framework="Metasploit Meterpreter",
                confidence=0.88,
                technique_id="T1071.001",
                matched_indicators=[
                    "Metasploit Reverse HTTP 8-bit checksum (92)",
                    f"Classic Meterpreter User-Agent: {user_agent}",
                ],
                details={"checksum": 92, "user_agent": user_agent},
            )

    # 5. Sliver C2 Detection
    # Procedural asset paths (.woff, .png, .js) with embedded session query / cookie
    if re.search(r"\.(woff2?|ttf|png|svg|ico)$", clean_path, re.IGNORECASE):
        if len(cookie) > 20 or "?" in path:
            return C2FingerprintResult(
                framework="Sliver C2",
                confidence=0.75,
                technique_id="T1071.001",
                matched_indicators=[
                    "Sliver procedural asset extension masquerade with session query/cookie",
                    f"Path: {clean_path}",
                ],
                details={"path": clean_path, "cookie_len": len(cookie)},
            )

    return None
