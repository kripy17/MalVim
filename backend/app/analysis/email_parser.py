"""MalVim Email Threat & Header Forensic Parser.

Parses RFC 822/MIME (.eml) and Outlook Compound (.msg) email files:
- Visual headers (From, To, Cc, Subject, Date, Message-ID, Return-Path, Reply-To)
- SPF / DKIM / DMARC authentication result extraction
- Chronological hop-relay path graph with per-hop transit delays
- Safe defanged attachment extraction (.malware, 0o644, SHA-256)
- Embedded URL extraction and spearphishing link discovery
"""

from __future__ import annotations

import email
import hashlib
import ipaddress
import logging
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from email.header import decode_header
from email.parser import BytesParser
from email.policy import default as default_policy
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlparse

from .ole_parser import OLE_MAGIC, OLECompoundFile

logger = logging.getLogger("malvim.analysis.email_parser")

RE_URL = re.compile(r"https?://[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;%=]+", re.IGNORECASE)
RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b")
DANGEROUS_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".wsf",
    ".iso", ".img", ".vhd", ".lnk", ".docm", ".xlsm", ".pptm", ".rtf",
    ".zip", ".7z", ".rar", ".cab", ".tar", ".gz",
}


@dataclass
class EmailHop:
    """A single relay hop in the email transmission route."""

    hop: int
    from_host: str
    by_host: str
    src_ip: str = ""
    timestamp: str = ""
    delay_sec: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EmailAttachment:
    """An attachment extracted and defanged from an email."""

    filename: str
    defanged_name: str
    content_type: str
    size_bytes: int
    md5: str
    sha256: str
    is_suspicious: bool
    is_executable: bool
    data: bytes = field(default=b"", repr=False)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("data", None)
        return d


@dataclass
class EmailAnalysisResult:
    """Consolidated email threat and forensic triage findings."""

    subject: str
    from_address: str
    to_addresses: list[str]
    cc_addresses: list[str]
    date: str
    message_id: str
    return_path: str
    reply_to: str
    auth_results: dict[str, str]  # spf, dkim, dmarc
    hop_graph: list[dict[str, Any]]
    attachments: list[dict[str, Any]]
    extracted_urls: list[str]
    body_plain: str
    body_html: str
    threat_tags: list[str]
    mitre_techniques: list[str]
    risk: str  # "clean", "suspicious", "malicious"
    score: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _safe_header_str(val: Any) -> str:
    """Decode potentially RFC 2047 encoded email header to Unicode string."""
    if not val:
        return ""
    val_str = str(val)
    try:
        decoded_parts = decode_header(val_str)
        result = []
        for part, encoding in decoded_parts:
            if isinstance(part, bytes):
                result.append(part.decode(encoding or "utf-8", errors="replace"))
            else:
                result.append(str(part))
        return "".join(result).strip()
    except Exception:
        return val_str.strip()


def parse_authentication_results(headers: list[tuple[str, str]]) -> dict[str, str]:
    """Extract SPF, DKIM, and DMARC status from headers."""
    results = {"spf": "none", "dkim": "none", "dmarc": "none"}

    for name, value in headers:
        name_lower = name.lower()
        val_lower = value.lower()

        # 1. Authentication-Results header
        if name_lower in ("authentication-results", "arc-authentication-results"):
            # Check SPF
            spf_match = re.search(r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b", val_lower)
            if spf_match and results["spf"] in ("none", "neutral"):
                results["spf"] = spf_match.group(1)

            # Check DKIM
            dkim_match = re.search(r"\bdkim=(pass|fail|none|temperror|permerror)\b", val_lower)
            if dkim_match and results["dkim"] == "none":
                results["dkim"] = dkim_match.group(1)

            # Check DMARC
            dmarc_match = re.search(r"\bdmarc=(pass|fail|none|temperror|permerror|bestguesspass)\b", val_lower)
            if dmarc_match and results["dmarc"] == "none":
                results["dmarc"] = dmarc_match.group(1)

        # 2. Received-SPF header
        elif name_lower == "received-spf":
            first_word = val_lower.split()[0] if val_lower.split() else ""
            if first_word in ("pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"):
                results["spf"] = first_word

        # 3. DKIM-Signature present
        elif name_lower == "dkim-signature":
            if results["dkim"] == "none":
                results["dkim"] = "present"

    return results


def parse_received_hops(received_headers: list[str]) -> list[EmailHop]:
    """Parse chronological transmission hops and delays from Received: headers."""
    # Received headers appear in reverse order: top is destination, bottom is first relay
    hops: list[EmailHop] = []
    raw_hops_reversed = list(reversed(received_headers))
    prev_dt: datetime | None = None

    for idx, hdr in enumerate(raw_hops_reversed, start=1):
        clean_hdr = " ".join(hdr.split())

        from_host = ""
        by_host = ""
        src_ip = ""
        timestamp = ""
        delay_sec = 0.0

        # Extract from
        from_match = re.search(r"\bfrom\s+([^\s;()]+)", clean_hdr, re.IGNORECASE)
        if from_match:
            from_host = from_match.group(1).strip()

        # Extract by
        by_match = re.search(r"\bby\s+([^\s;()]+)", clean_hdr, re.IGNORECASE)
        if by_match:
            by_host = by_match.group(1).strip()

        # Extract IP
        ip_match = RE_IPV4.search(clean_hdr)
        if ip_match:
            try:
                ip_obj = ipaddress.ip_address(ip_match.group(0))
                if not ip_obj.is_loopback:
                    src_ip = ip_match.group(0)
            except ValueError:
                pass

        # Extract Date after ';'
        if ";" in clean_hdr:
            date_part = clean_hdr.split(";", 1)[1].strip()
            try:
                dt = parsedate_to_datetime(date_part)
                timestamp = dt.isoformat()
                if prev_dt:
                    diff = (dt - prev_dt).total_seconds()
                    delay_sec = max(0.0, diff)
                prev_dt = dt
            except Exception:
                timestamp = date_part

        hops.append(
            EmailHop(
                hop=idx,
                from_host=from_host or "unknown",
                by_host=by_host or "unknown",
                src_ip=src_ip,
                timestamp=timestamp,
                delay_sec=round(delay_sec, 2),
            )
        )

    return hops


def _parse_msg_file(content: bytes) -> EmailAnalysisResult:
    """Parse Microsoft Outlook Compound (.msg) file using OLECompoundFile."""
    ole = OLECompoundFile(content)
    subject = ""
    sender = ""
    body_plain = ""
    body_html = ""
    date_str = ""

    # Common Outlook MAPI property stream IDs
    # 0037: PR_SUBJECT
    # 0C1F: PR_SENDER_NAME
    # 1000: PR_BODY
    # 1013: PR_HTML
    for name in ole.list_streams():
        name_upper = name.upper()
        if "0037001" in name_upper:  # PR_SUBJECT
            raw = ole.read_stream(name)
            subject = raw.decode("utf-16le" if "001F" in name_upper else "utf-8", errors="replace").rstrip("\x00")
        elif "0C1F001" in name_upper or "5D01001" in name_upper:  # PR_SENDER_NAME
            raw = ole.read_stream(name)
            sender = raw.decode("utf-16le" if "001F" in name_upper else "utf-8", errors="replace").rstrip("\x00")
        elif "1000001" in name_upper:  # PR_BODY
            raw = ole.read_stream(name)
            body_plain = raw.decode("utf-16le" if "001F" in name_upper else "utf-8", errors="replace").rstrip("\x00")
        elif "1013010" in name_upper or "1013001" in name_upper:  # PR_HTML
            raw = ole.read_stream(name)
            body_html = raw.decode("utf-8", errors="replace").rstrip("\x00")

    # Fallback text search if streams not found
    if not subject:
        subj_match = re.search(rb"Subject:\s*([^\r\n]+)", content, re.IGNORECASE)
        if subj_match:
            subject = subj_match.group(1).decode("latin-1", errors="replace").strip()

    urls: set[str] = set()
    for u in RE_URL.findall(body_plain + "\n" + body_html):
        urls.add(u)

    threat_tags: list[str] = []
    mitre: list[str] = []
    score = 0

    if urls:
        score += 20
        threat_tags.append("Email.ContainsURLs")
        mitre.append("T1566.002")

    risk = "clean"
    if score >= 40:
        risk = "malicious"
    elif score >= 20:
        risk = "suspicious"

    return EmailAnalysisResult(
        subject=subject or "Untitled Message",
        from_address=sender or "unknown",
        to_addresses=[],
        cc_addresses=[],
        date=date_str,
        message_id="",
        return_path="",
        reply_to="",
        auth_results={"spf": "none", "dkim": "none", "dmarc": "none"},
        hop_graph=[],
        attachments=[],
        extracted_urls=sorted(list(urls)),
        body_plain=body_plain,
        body_html=body_html,
        threat_tags=threat_tags,
        mitre_techniques=mitre,
        risk=risk,
        score=score,
    )


def parse_email_bytes(content: bytes, filename: str = "sample.eml") -> EmailAnalysisResult:
    """Parse .eml or .msg bytes into a structured forensic EmailAnalysisResult."""
    if content.startswith(OLE_MAGIC) or filename.lower().endswith(".msg"):
        try:
            return _parse_msg_file(content)
        except Exception as exc:
            logger.warning("Error parsing OLE .msg compound file: %s; falling back to MIME parser", exc)

    msg = BytesParser(policy=default_policy).parsebytes(content)

    subject = _safe_header_str(msg.get("subject", ""))
    from_addr = _safe_header_str(msg.get("from", ""))
    to_addr = [_safe_header_str(t) for t in msg.get_all("to", [])]
    cc_addr = [_safe_header_str(c) for c in msg.get_all("cc", [])]
    date_val = _safe_header_str(msg.get("date", ""))
    message_id = _safe_header_str(msg.get("message-id", ""))
    return_path = _safe_header_str(msg.get("return-path", ""))
    reply_to = _safe_header_str(msg.get("reply-to", ""))

    # Raw header pairs for authentication parsing
    header_pairs = [(k, str(v)) for k, v in msg.items()]
    auth_results = parse_authentication_results(header_pairs)

    # Received headers for hop graph
    received_headers = [str(v) for k, v in msg.items() if k.lower() == "received"]
    hop_graph = parse_received_hops(received_headers)

    body_plain_parts: list[str] = []
    body_html_parts: list[str] = []
    attachments: list[EmailAttachment] = []
    urls: set[str] = set()

    for part in msg.walk():
        content_type = part.get_content_type()
        disposition = part.get_content_disposition() or ""
        part_filename = part.get_filename()

        if part_filename or disposition.lower() == "attachment":
            raw_name = part_filename or f"attachment_{len(attachments) + 1}.bin"
            clean_name = re.sub(r'[\\/*?:"<>|]', "_", raw_name)
            clean_name = clean_name.replace("..", "_").strip() or "attachment.bin"

            payload = part.get_payload(decode=True) or b""
            size_bytes = len(payload)
            sha256 = hashlib.sha256(payload).hexdigest()
            md5 = hashlib.md5(payload).hexdigest()

            ext = ("." + clean_name.split(".")[-1].lower()) if "." in clean_name else ""
            is_suspicious_ext = ext in DANGEROUS_EXTENSIONS
            is_exec = ext in {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta"}
            defanged_name = f"{clean_name}.malware" if is_suspicious_ext else clean_name

            attachments.append(
                EmailAttachment(
                    filename=clean_name,
                    defanged_name=defanged_name,
                    content_type=content_type,
                    size_bytes=size_bytes,
                    md5=md5,
                    sha256=sha256,
                    is_suspicious=is_suspicious_ext,
                    is_executable=is_exec,
                    data=payload,
                )
            )
        elif content_type == "text/plain":
            payload_bytes = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            body_plain_parts.append(payload_bytes.decode(charset, errors="replace"))
        elif content_type == "text/html":
            payload_bytes = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            html_text = payload_bytes.decode(charset, errors="replace")
            body_html_parts.append(html_text)

    body_plain = "\n".join(body_plain_parts)
    body_html = "\n".join(body_html_parts)

    # Extract URLs from plain text and HTML
    for u in RE_URL.findall(body_plain):
        urls.add(u)
    for u in RE_URL.findall(body_html):
        urls.add(u)

    # HTML href attributes
    for m in re.finditer(r'href=["\'](https?://[^"\']+)["\']', body_html, re.IGNORECASE):
        urls.add(m.group(1))

    # Calculate threat scoring & MITRE ATT&CK
    threat_tags: list[str] = []
    mitre: list[str] = []
    score = 0

    has_suspicious_attachment = any(a.is_suspicious for a in attachments)
    has_exec_attachment = any(a.is_executable for a in attachments)

    if has_exec_attachment:
        threat_tags.append("Email.ExecutableAttachment")
        score += 45
        mitre.append("T1566.001")
    elif has_suspicious_attachment:
        threat_tags.append("Email.DangerousAttachment")
        score += 30
        mitre.append("T1566.001")

    if auth_results.get("spf") in ("fail", "softfail"):
        threat_tags.append("Email.SPFFail")
        score += 20
    if auth_results.get("dkim") == "fail":
        threat_tags.append("Email.DKIMFail")
        score += 15
    if auth_results.get("dmarc") == "fail":
        threat_tags.append("Email.DMARCFail")
        score += 20

    if urls:
        threat_tags.append("Email.ContainsURLs")
        if not mitre:
            mitre.append("T1566.002")
        score += 15

    # Check for phishing keywords in subject or body
    suspicious_keywords = ["urgent", "verify account", "password expired", "wire transfer", "invoice attached", "action required"]
    text_to_check = (subject + " " + body_plain).lower()
    if any(k in text_to_check for k in suspicious_keywords):
        threat_tags.append("Email.PhishingKeywords")
        score += 15
        if "T1566.002" not in mitre:
            mitre.append("T1566.002")

    score = min(100, score)
    risk = "clean"
    if score >= 40:
        risk = "malicious"
    elif score >= 20:
        risk = "suspicious"

    return EmailAnalysisResult(
        subject=subject or "Untitled Message",
        from_address=from_addr or "unknown",
        to_addresses=to_addr,
        cc_addresses=cc_addr,
        date=date_val,
        message_id=message_id,
        return_path=return_path,
        reply_to=reply_to,
        auth_results=auth_results,
        hop_graph=[h.to_dict() for h in hop_graph],
        attachments=[a.to_dict() for a in attachments],
        extracted_urls=sorted(list(urls)),
        body_plain=body_plain,
        body_html=body_html,
        threat_tags=threat_tags,
        mitre_techniques=sorted(list(set(mitre))),
        risk=risk,
        score=score,
    )
