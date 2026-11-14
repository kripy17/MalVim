"""MalVim DNS Tunneling Detection & Downstream Tasking Engine (Master Phase 13).

Provides Shannon entropy analysis, length heuristics, and multi-encoding decoders
(Base32, Base64/Base64URL, Hex) for DNS query labels. Emits T1071.004 / T1048.003
telemetry and delivers simulated downstream tasking in TXT responses.
"""

from __future__ import annotations

import base64
import binascii
import collections
import logging
import math
import re
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("malvim.network.dns_tunneling")


def calculate_shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    length = len(data)
    counts = collections.Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


@dataclass
class DnsTunnelMatch:
    """Structured detection result for DNS tunneling query."""

    domain: str
    suspicious_label: str
    entropy: float
    encoding: str  # "base32" | "base64" | "hex" | "high_entropy"
    decoded_bytes: bytes | None
    decoded_text: str | None
    is_tunneling: bool
    simulated_task: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "suspicious_label": self.suspicious_label,
            "entropy": self.entropy,
            "encoding": self.encoding,
            "decoded_preview": self.decoded_text[:100] if self.decoded_text else None,
            "is_tunneling": self.is_tunneling,
            "simulated_task": self.simulated_task,
            "extra": self.extra,
        }


class DnsTunnelingEngine:
    """Detects DNS exfiltration/C2 channels and generates simulated downstream tasking."""

    def __init__(
        self,
        entropy_threshold: float = 3.5,
        min_label_len: int = 24,
        min_aggregate_len: int = 30,
    ) -> None:
        self.entropy_threshold = entropy_threshold
        self.min_label_len = min_label_len
        self.min_aggregate_len = min_aggregate_len
        self.assembled_streams: dict[str, bytearray] = collections.defaultdict(bytearray)
        self.task_queue: list[str] = [
            "whoami",
            "sleep 60",
            "CMD:hostname",
            "malvim-beacon-ack",
        ]
        self.interaction_history: list[DnsTunnelMatch] = []

    def queue_task(self, task: str) -> None:
        """Enqueue downstream task to be dispatched in TXT answers."""
        self.task_queue.append(task)

    def inspect_query(
        self,
        domain: str,
        qtype: str = "A",
        client_ip: str = "127.0.0.1",
    ) -> DnsTunnelMatch | None:
        """Inspect domain query for high-entropy / encoded tunneling patterns."""
        clean_domain = domain.strip().rstrip(".")
        if not clean_domain:
            return None

        labels = clean_domain.split(".")
        if len(labels) < 2:
            return None

        # Exclude common legitimate root/SLDs
        subdomain_labels = labels[:-2] if len(labels) > 2 else labels[:-1]
        aggregate_subdomain = "".join(subdomain_labels)

        # 1. Identify suspicious label (longest or highest entropy)
        candidate_label = ""
        max_entropy = 0.0
        for lbl in subdomain_labels:
            ent = calculate_shannon_entropy(lbl)
            if ent > max_entropy and len(lbl) >= 8:
                max_entropy = ent
                candidate_label = lbl

        if not candidate_label and subdomain_labels:
            candidate_label = max(subdomain_labels, key=len)
            max_entropy = calculate_shannon_entropy(candidate_label)

        agg_entropy = calculate_shannon_entropy(aggregate_subdomain)

        # Check tunneling thresholds:
        # Long label (>24) with entropy >= 3.5 or aggregate subdomain length > 30 with entropy >= 3.2
        is_long = len(candidate_label) >= self.min_label_len or len(aggregate_subdomain) >= self.min_aggregate_len
        is_entropy_high = max_entropy >= self.entropy_threshold or agg_entropy >= 3.2

        if not (is_long and is_entropy_high):
            return None

        # 2. Attempt multi-encoding decoding
        decoded_bytes: bytes | None = None
        encoding = "high_entropy"

        # Check Hex
        clean_label = re.sub(r"[^a-zA-Z0-9+/=_-]", "", candidate_label)
        if re.fullmatch(r"[0-9a-fA-F]+", clean_label) and len(clean_label) % 2 == 0 and len(clean_label) >= 16:
            try:
                decoded_bytes = bytes.fromhex(clean_label)
                encoding = "hex"
            except Exception:
                pass

        # Check Base32 (often used in DNS because case-insensitive and no symbols)
        if decoded_bytes is None:
            b32_candidate = candidate_label.upper().replace("-", "").replace("_", "")
            if re.fullmatch(r"[A-Z2-7=]+", b32_candidate) and len(b32_candidate) >= 16:
                pad_needed = (8 - len(b32_candidate) % 8) % 8
                b32_padded = b32_candidate + ("=" * pad_needed)
                try:
                    dec = base64.b32decode(b32_padded, casefold=True)
                    if any(32 <= b <= 126 for b in dec):  # contains printable ASCII
                        decoded_bytes = dec
                        encoding = "base32"
                except Exception:
                    pass

        # Check Base64 / Base64URL
        if decoded_bytes is None:
            b64_candidate = candidate_label.replace("-", "+").replace("_", "/")
            if re.fullmatch(r"[A-Za-z0-9+/=]+", b64_candidate) and len(b64_candidate) >= 16:
                pad_needed = (4 - len(b64_candidate) % 4) % 4
                b64_padded = b64_candidate + ("=" * pad_needed)
                try:
                    dec = base64.b64decode(b64_padded)
                    if any(32 <= b <= 126 for b in dec):
                        decoded_bytes = dec
                        encoding = "base64"
                except Exception:
                    pass

        decoded_text = ""
        if decoded_bytes:
            decoded_text = decoded_bytes.decode("utf-8", errors="replace")
            # Store in stream reassembly
            stream_key = f"{client_ip}:{labels[-2]}.{labels[-1]}" if len(labels) >= 2 else client_ip
            self.assembled_streams[stream_key].extend(decoded_bytes)

        # 3. Formulate downstream simulated tasking
        simulated_task: str | None = None
        if qtype == "TXT" or self.task_queue:
            if self.task_queue:
                simulated_task = self.task_queue.pop(0)
                # re-append for persistent cyclic tasking
                self.task_queue.append(simulated_task)
            else:
                simulated_task = "ACK:OK"

        match = DnsTunnelMatch(
            domain=domain,
            suspicious_label=candidate_label,
            entropy=max(max_entropy, agg_entropy),
            encoding=encoding,
            decoded_bytes=decoded_bytes,
            decoded_text=decoded_text if decoded_text else None,
            is_tunneling=True,
            simulated_task=simulated_task,
            extra={
                "client_ip": client_ip,
                "qtype": qtype,
                "label_length": len(candidate_label),
                "aggregate_length": len(aggregate_subdomain),
            },
        )
        self.interaction_history.append(match)
        logger.info(
            "DNS Tunneling detected: domain=%s encoding=%s entropy=%.2f text=%r",
            domain,
            encoding,
            match.entropy,
            decoded_text[:40] if decoded_text else "",
        )
        return match

    def get_assembled_stream(self, key: str) -> bytes:
        """Retrieve full reassembled exfiltration stream for host or client."""
        return bytes(self.assembled_streams.get(key, b""))


# Singleton instance
_dns_tunnel_engine: DnsTunnelingEngine | None = None


def get_dns_tunneling_engine() -> DnsTunnelingEngine:
    global _dns_tunnel_engine
    if _dns_tunnel_engine is None:
        _dns_tunnel_engine = DnsTunnelingEngine()
    return _dns_tunnel_engine
