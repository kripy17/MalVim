"""OpenWare Multi-Layer Recursive Script Deobfuscator ("Peel View").

Recursively detects, unwraps, and formats multi-stage script droppers:
1. PowerShell Base64 (-enc, -EncodedCommand, [Convert]::FromBase64String) with UTF-16LE decoding.
2. Bash / POSIX sh Base64 (base64 -d, base64 --decode, openssl enc -d -base64) with UTF-8 decoding.
3. Hex-encoded byte strings (\\x41\\x42, 0x41,0x42, or hex stream pipelines).
4. URL-encoded (%20, %2e, %2f) script droppers.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import re
import urllib.parse
from typing import Any

logger = logging.getLogger("openware.analysis.deobfuscator")

# 1. PowerShell Base64 Patterns
RE_PS_ENC_FLAG = re.compile(
    r"(?:-[eE](?:nc(?:odedcommand)?)?)\s+['\"]?([A-Za-z0-9+/=]{8,})['\"]?",
    re.IGNORECASE,
)
RE_PS_CONVERT_B64 = re.compile(
    r"\[(?:System\.)?Convert\]::FromBase64String\(\s*['\"]([A-Za-z0-9+/=]{8,})['\"]\s*\)",
    re.IGNORECASE,
)

# 2. Bash / POSIX sh Base64 Patterns
RE_BASH_ECHO_PIPE = re.compile(
    r"echo\s+(?:-n\s+)?['\"]?([A-Za-z0-9+/=]{8,})['\"]?\s*\|\s*(?:base64\s+(?:-d|--decode|-D)|openssl\s+enc\s+-d\s+-base64)",
    re.IGNORECASE,
)
RE_BASH_HERESTRING = re.compile(
    r"base64\s+(?:-d|--decode|-D)\s*<<<\s*['\"]?([A-Za-z0-9+/=]{8,})['\"]?",
    re.IGNORECASE,
)
RE_BASH_GENERIC_B64 = re.compile(
    r"(?:base64\s+(?:-d|--decode|-D)|openssl\s+enc\s+-d\s+-base64)\s+.*?['\"]?([A-Za-z0-9+/=]{12,})['\"]?",
    re.IGNORECASE,
)

# 3. Hex Escaped Byte Patterns
RE_HEX_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
RE_HEX_0X_ARRAY = re.compile(r"0x[0-9a-fA-F]{2}(?:\s*,\s*0x[0-9a-fA-F]{2}){3,}")
RE_HEX_XXD_PIPE = re.compile(
    r"echo\s+['\"]?([0-9a-fA-F]{8,})['\"]?\s*\|\s*xxd\s+-r\s+-p",
    re.IGNORECASE,
)

# 4. URL Encoding Pattern
RE_URL_PERCENT = re.compile(r"(?:%[0-9a-fA-F]{2}){2,}")


def _clean_b64(b64_str: str) -> str:
    """Normalize base64 string padding."""
    b64_clean = b64_str.strip().strip("'\"")
    pad = len(b64_clean) % 4
    if pad > 0:
        b64_clean += "=" * (4 - pad)
    return b64_clean


def _try_decode_powershell_b64(raw_b64: str) -> str | None:
    """Decode PowerShell UTF-16LE Base64 blob into printable string."""
    try:
        clean = _clean_b64(raw_b64)
        raw_bytes = base64.b64decode(clean)
        # PowerShell -enc stores UTF-16LE characters
        try:
            decoded = raw_bytes.decode("utf-16le")
            if any(c.isprintable() for c in decoded) and len(decoded.strip()) > 3:
                return decoded.strip()
        except Exception:
            pass
        # Fallback to UTF-8
        decoded_utf8 = raw_bytes.decode("utf-8", errors="ignore")
        if any(c.isprintable() for c in decoded_utf8) and len(decoded_utf8.strip()) > 3:
            return decoded_utf8.strip()
    except Exception:
        pass
    return None


def _try_decode_bash_b64(raw_b64: str) -> str | None:
    """Decode standard UTF-8 Base64 string."""
    try:
        clean = _clean_b64(raw_b64)
        raw_bytes = base64.b64decode(clean)
        decoded = raw_bytes.decode("utf-8", errors="replace")
        if any(c.isprintable() for c in decoded) and len(decoded.strip()) > 3:
            return decoded.strip()
    except Exception:
        pass
    return None


def _try_decode_hex(hex_str: str) -> str | None:
    """Decode hex escapes or hex byte streams."""
    try:
        if "\\x" in hex_str or "\\X" in hex_str:
            cleaned = re.sub(r"\\[xX]", "", hex_str)
            raw_bytes = bytes.fromhex(cleaned)
            return raw_bytes.decode("utf-8", errors="replace").strip()
        if "0x" in hex_str:
            parts = [p.strip() for p in hex_str.split(",") if p.strip()]
            byte_vals = [int(p, 16) for p in parts if p.startswith("0x")]
            raw_bytes = bytes(byte_vals)
            return raw_bytes.decode("utf-8", errors="replace").strip()
        # Plain hex stream
        raw_bytes = bytes.fromhex(hex_str.strip())
        return raw_bytes.decode("utf-8", errors="replace").strip()
    except Exception:
        pass
    return None


def unwrap_single_layer(content: str) -> tuple[str, str] | None:
    """Attempt one layer of deobfuscation. Returns (method, decoded_content) or None."""
    if not content or len(content.strip()) < 6:
        return None

    # 1. PowerShell -enc / -EncodedCommand
    m_ps = RE_PS_ENC_FLAG.search(content)
    if m_ps:
        decoded = _try_decode_powershell_b64(m_ps.group(1))
        if decoded and decoded != content:
            return "powershell_base64_utf16le", decoded

    # 2. PowerShell [Convert]::FromBase64String
    m_ps_conv = RE_PS_CONVERT_B64.search(content)
    if m_ps_conv:
        decoded = _try_decode_powershell_b64(m_ps_conv.group(1))
        if decoded and decoded != content:
            return "powershell_convert_base64", decoded

    # 3. Bash echo ... | base64 -d
    m_bash_echo = RE_BASH_ECHO_PIPE.search(content)
    if m_bash_echo:
        decoded = _try_decode_bash_b64(m_bash_echo.group(1))
        if decoded and decoded != content:
            return "bash_base64", decoded

    # 4. Bash base64 -d <<< ...
    m_bash_here = RE_BASH_HERESTRING.search(content)
    if m_bash_here:
        decoded = _try_decode_bash_b64(m_bash_here.group(1))
        if decoded and decoded != content:
            return "bash_base64", decoded

    # 5. Bash generic base64 -d
    m_bash_gen = RE_BASH_GENERIC_B64.search(content)
    if m_bash_gen:
        decoded = _try_decode_bash_b64(m_bash_gen.group(1))
        if decoded and decoded != content:
            return "bash_base64", decoded

    # 6. Hex escaped byte sequence (\x41\x42\x43...)
    m_hex_esc = RE_HEX_ESCAPES.search(content)
    if m_hex_esc:
        decoded = _try_decode_hex(m_hex_esc.group(0))
        if decoded and decoded != content:
            return "hex_escapes", decoded

    # 7. Hex 0x41, 0x42 array
    m_hex_0x = RE_HEX_0X_ARRAY.search(content)
    if m_hex_0x:
        decoded = _try_decode_hex(m_hex_0x.group(0))
        if decoded and decoded != content:
            return "hex_array", decoded

    # 8. Hex xxd pipeline (echo ... | xxd -r -p)
    m_xxd = RE_HEX_XXD_PIPE.search(content)
    if m_xxd:
        decoded = _try_decode_hex(m_xxd.group(1))
        if decoded and decoded != content:
            return "hex_xxd", decoded

    # 9. URL Percent-Encoding
    if "%" in content and RE_URL_PERCENT.search(content):
        unquoted = urllib.parse.unquote(content)
        if unquoted != content and len(unquoted.strip()) >= 5:
            return "url_percent", unquoted

    # 10. Fallback standalone Base64 block inside command line
    # If string is purely or primarily a valid Base64 blob >= 24 chars
    stripped = content.strip().strip("'\"")
    if len(stripped) >= 24 and re.fullmatch(r"[A-Za-z0-9+/=]+", stripped):
        decoded_ps = _try_decode_powershell_b64(stripped)
        if decoded_ps and decoded_ps != content:
            return "standalone_base64_utf16le", decoded_ps
        decoded_b = _try_decode_bash_b64(stripped)
        if decoded_b and decoded_b != content:
            return "standalone_base64_utf8", decoded_b

    return None


def recursive_deobfuscate_cmd(cmdline: str, max_depth: int = 5) -> list[dict[str, str]]:
    """Recursively peels obfuscated script layers up to max_depth.
    
    Returns:
        [
            {"layer": 0, "method": "raw", "content": "..."},
            {"layer": 1, "method": "powershell_base64_utf16le", "content": "..."},
            ...
        ]
    """
    if not cmdline:
        return []

    layers: list[dict[str, str]] = [
        {"layer": 0, "method": "raw", "content": cmdline.strip()}
    ]

    current_text = cmdline.strip()
    visited_hashes = {hashlib.sha256(current_text.encode("utf-8")).hexdigest()}

    for depth in range(1, max_depth + 1):
        unwrapped = unwrap_single_layer(current_text)
        if not unwrapped:
            break

        method, next_text = unwrapped
        text_hash = hashlib.sha256(next_text.encode("utf-8")).hexdigest()
        if text_hash in visited_hashes:
            break  # Prevent infinite decoding loops
        visited_hashes.add(text_hash)

        layers.append({
            "layer": depth,
            "method": method,
            "content": next_text,
        })
        current_text = next_text

    return layers
