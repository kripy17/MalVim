"""OpenWare In-Flight Honeytoken Outbound Tripwire Detector.

Monitors all outbound network traffic (HTTP cleartext, HTTPS decrypted MitM,
and DNS lookups) for exfiltration of decoy credentials, SSH keys, crypto wallets,
and corporate secrets seeded in the guest environment.
"""

from __future__ import annotations

import base64
import logging
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

from ..telemetry.models import ActorInfo, EventTarget, GuestEvent

logger = logging.getLogger("openware.network.honeytoken_detector")

HONEYTOKEN_SIGNATURES: dict[str, dict[str, Any]] = {
    "aws_access_key": {
        "name": "AWS Access Key",
        "value": "AKIAIOSFODNN7CANARY",
        "tags": ["infostealer", "honeytoken:tripped", "honeytoken:aws", "T1552", "T1048"],
    },
    "ssh_key": {
        "name": "Decoy SSH Key",
        "value": "malvim-canary-key",
        "tags": ["infostealer", "honeytoken:tripped", "honeytoken:ssh", "T1552.004", "T1048"],
    },
    "crypto_wallet": {
        "name": "Decoy Bitcoin Address",
        "value": "bc1qcanarytoken",
        "tags": ["infostealer", "honeytoken:tripped", "honeytoken:crypto", "T1005", "T1048"],
    },
    "corp_username": {
        "name": "Decoy Corporate Username",
        "value": "sec_admin@corp.internal",
        "tags": ["infostealer", "honeytoken:tripped", "honeytoken:credentials", "T1555", "T1048"],
    },
    "corp_password": {
        "name": "Decoy Corporate Password",
        "value": "Hunter2!CanaryToken",
        "tags": ["infostealer", "honeytoken:tripped", "honeytoken:credentials", "T1555", "T1048"],
    },
}


@dataclass
class HoneytokenMatch:
    token_id: str
    token_name: str
    token_value: str
    matched_text: str
    location: str
    tags: list[str]


class HoneytokenDetector:
    """Detects outbound leakage of seeded guest honeytokens across web and DNS sinks."""

    def __init__(self, custom_signatures: dict[str, dict[str, Any]] | None = None) -> None:
        self.signatures = custom_signatures or HONEYTOKEN_SIGNATURES

    def inspect_text(self, text: str, location: str = "payload") -> list[HoneytokenMatch]:
        """Inspect a string against all honeytoken signatures, handling URL & base64 encoding."""
        if not text:
            return []

        matches: list[HoneytokenMatch] = []
        unquoted = urllib.parse.unquote(text)
        lower_text = text.lower()
        lower_unquoted = unquoted.lower()

        for token_id, meta in self.signatures.items():
            val = meta["value"]
            val_lower = val.lower()

            hit = False
            preview = ""

            if val in text or val in unquoted:
                hit = True
                idx = text.find(val) if val in text else unquoted.find(val)
                src = text if val in text else unquoted
                start = max(0, idx - 20)
                end = min(len(src), idx + len(val) + 20)
                preview = src[start:end]
            elif val_lower in lower_text or val_lower in lower_unquoted:
                hit = True
                idx = lower_text.find(val_lower) if val_lower in lower_text else lower_unquoted.find(val_lower)
                src = text if val_lower in lower_text else unquoted
                start = max(0, idx - 20)
                end = min(len(src), idx + len(val) + 20)
                preview = src[start:end]
            else:
                # Check base64 encoded variant (first 12+ chars)
                try:
                    b64_val = base64.b64encode(val.encode("ascii")).decode("ascii").strip("=")
                    if len(b64_val) >= 8 and b64_val in text:
                        hit = True
                        preview = f"[base64] {b64_val}"
                except Exception:
                    pass

            if hit:
                matches.append(
                    HoneytokenMatch(
                        token_id=token_id,
                        token_name=meta["name"],
                        token_value=val,
                        matched_text=preview or val,
                        location=location,
                        tags=meta.get("tags", ["infostealer", "honeytoken:tripped", "T1555", "T1048"]),
                    )
                )

        return matches

    def inspect_http(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: str | bytes | None = None,
    ) -> list[HoneytokenMatch]:
        """Inspect full HTTP request components (path, query, headers, body)."""
        matches: list[HoneytokenMatch] = []

        # Check path and query string
        matches.extend(self.inspect_text(path, location=f"http_path ({method})"))

        # Check headers
        for k, v in headers.items():
            h_matches = self.inspect_text(v, location=f"header:{k}")
            matches.extend(h_matches)

        # Check request body
        if body:
            if isinstance(body, bytes):
                try:
                    body_text = body.decode("utf-8")
                except UnicodeDecodeError:
                    body_text = body.decode("iso-8859-1", errors="replace")
            else:
                body_text = str(body)

            matches.extend(self.inspect_text(body_text, location="http_body"))

        return matches

    def inspect_dns(self, query_name: str) -> list[HoneytokenMatch]:
        """Inspect DNS query hostname."""
        return self.inspect_text(query_name, location="dns_query")

    def create_event(
        self,
        match: HoneytokenMatch,
        session_id: str,
        relative_sec: float = 0.0,
        source: str = "fake_http",
    ) -> GuestEvent:
        """Construct authoritative malicious GuestEvent for tripped honeytoken."""
        return GuestEvent(
            session_id=session_id,
            timestamp_ns=time.time_ns(),
            relative_sec=relative_sec,
            category="alert",
            action="honeytoken_exfiltration",
            severity="malicious",
            actor=ActorInfo(exe="infostealer"),
            target=EventTarget(
                type="network",
                details={
                    "token": match.token_name,
                    "preview": match.matched_text,
                    "token_id": match.token_id,
                    "token_value": match.token_value,
                    "location": match.location,
                    "attribution": "Conclusive Infostealer Exfiltration",
                },
            ),
            tags=list(set(["infostealer", "honeytoken:tripped", "T1555", "T1048"] + match.tags)),
            source=source,
        )


_detector_instance: HoneytokenDetector | None = None


def get_honeytoken_detector() -> HoneytokenDetector:
    global _detector_instance
    if _detector_instance is None:
        _detector_instance = HoneytokenDetector()
    return _detector_instance
