"""MalVim Web Threat, Phishing, Quishing & HTML Smuggling Engine.

Analyzes URL landing pages, HTTP redirect chains, credential harvesters,
HTML smuggling payloads, QR code lures ("Quishing"), and favicon kit clustering.
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import html
import io
import logging
import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger("malvim.analysis.phishing")

try:
    from PIL import Image
    _PIL_AVAILABLE = True
except ImportError:
    _PIL_AVAILABLE = False


@dataclass
class RedirectHop:
    """A single HTTP redirect hop in a multi-hop navigation chain."""

    hop: int
    status_code: int
    location: str
    server: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PhishingAnalysisResult:
    """Authoritative phishing and web threat classification finding."""

    is_phishing: bool
    confidence: float
    score: int
    target_url: str
    page_title: str = ""
    final_url: str = ""
    threat_tags: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    has_password_input: bool = False
    has_external_form: bool = False
    indicators: list[str] = field(default_factory=list)
    extracted_forms: list[dict[str, str]] = field(default_factory=list)
    has_html_smuggling: bool = False
    smuggled_payloads: list[dict[str, Any]] = field(default_factory=list)
    has_qr_code: bool = False
    qr_data: list[str] = field(default_factory=list)
    favicon_hashes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SUSPICIOUS_BRANDS: dict[str, list[str]] = {
    "Microsoft": ["microsoft", "office 365", "office365", "outlook", "onedrive", "sharepoint", "azure"],
    "Google": ["google", "gmail", "google docs", "google drive", "google workspace"],
    "Apple": ["apple id", "icloud", "apple account"],
    "Financial": ["paypal", "bank of america", "wells fargo", "chase", "citibank"],
    "DocuSign": ["docusign", "sign document", "secure document review"],
}


def murmurhash3_32(key: bytes, seed: int = 0) -> int:
    """Pure-Python signed 32-bit MurmurHash3 implementation matching Shodan / mmh3."""
    length = len(key)
    nblocks = length // 4
    h1 = seed
    c1 = 0xCC9E2D51
    c2 = 0x1B873593

    for i in range(nblocks):
        k1 = int.from_bytes(key[i * 4 : (i + 1) * 4], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF

        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = ((h1 * 5) + 0xE6546B64) & 0xFFFFFFFF

    tail = key[nblocks * 4 :]
    k1 = 0
    tail_len = len(tail)
    if tail_len == 3:
        k1 ^= tail[2] << 16
    if tail_len >= 2:
        k1 ^= tail[1] << 8
    if tail_len >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= (h1 >> 16)
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= (h1 >> 13)
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= (h1 >> 16)

    # Convert to signed 32-bit integer
    if h1 >= 0x80000000:
        return h1 - 0x100000000
    return h1


def compute_favicon_hashes(favicon_bytes: bytes) -> dict[str, Any]:
    """Compute MD5 and Shodan-compatible MurmurHash3 hashes for favicon bytes."""
    if not favicon_bytes:
        return {}
    md5_hash = hashlib.md5(favicon_bytes, usedforsecurity=False).hexdigest()
    # Shodan encodes base64 with newlines every 76 chars
    b64_with_newlines = codecs.encode(favicon_bytes, "base64")
    mmh3_hash = murmurhash3_32(b64_with_newlines)
    return {
        "md5": md5_hash,
        "murmur3": mmh3_hash,
        "size_bytes": len(favicon_bytes),
    }


def detect_qr_code_in_image(image_bytes: bytes) -> tuple[bool, list[str]]:
    """Scan image bytes for QR Code patterns (Finder patterns 1:1:3:1:1 ratio) or embedded URLs."""
    if not _PIL_AVAILABLE or len(image_bytes) < 32:
        return False, []

    detected_urls: list[str] = []
    # Check if raw bytes contain URL string
    urls_in_raw = re.findall(rb"https?://[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;%=]+", image_bytes)
    for u in urls_in_raw:
        try:
            detected_urls.append(u.decode("utf-8"))
        except Exception:
            pass

    try:
        img = Image.open(io.BytesIO(image_bytes))
        img = img.convert("L")  # Convert to grayscale
        width, height = img.size

        # Quick dimensional sanity check for QR codes (typically square or square-ish)
        if width < 21 or height < 21:
            return bool(detected_urls), detected_urls

        # Threshold to binary (0 or 255)
        # Scan several horizontal scanlines for 1:1:3:1:1 black-white-black-white-black ratio
        pixels = img.load()
        pattern_hits = 0

        # Sample rows at 20%, 40%, 60%, 80%
        sample_rows = [int(height * f) for f in (0.1, 0.2, 0.3, 0.5, 0.7, 0.8, 0.9)]
        for y in sample_rows:
            row_runs: list[tuple[int, int]] = []  # (color 0 or 1, length)
            current_color = 1 if pixels[0, y] > 128 else 0
            current_len = 0

            for x in range(width):
                c = 1 if pixels[x, y] > 128 else 0
                if c == current_color:
                    current_len += 1
                else:
                    row_runs.append((current_color, current_len))
                    current_color = c
                    current_len = 1
            row_runs.append((current_color, current_len))

            # Look for 5 consecutive runs with ratio approx 1:1:3:1:1 (black:white:black:white:black)
            for i in range(len(row_runs) - 4):
                if (
                    row_runs[i][0] == 0
                    and row_runs[i + 1][0] == 1
                    and row_runs[i + 2][0] == 0
                    and row_runs[i + 3][0] == 1
                    and row_runs[i + 4][0] == 0
                ):
                    r1 = row_runs[i][1]
                    r2 = row_runs[i + 1][1]
                    r3 = row_runs[i + 2][1]
                    r4 = row_runs[i + 3][1]
                    r5 = row_runs[i + 4][1]
                    total = r1 + r2 + r3 + r4 + r5
                    if total >= 7:
                        unit = total / 7.0
                        # Check tolerances for 1:1:3:1:1
                        if (
                            abs(r1 - unit) <= unit * 0.75
                            and abs(r2 - unit) <= unit * 0.75
                            and abs(r3 - 3 * unit) <= unit * 1.5
                            and abs(r4 - unit) <= unit * 0.75
                            and abs(r5 - unit) <= unit * 0.75
                        ):
                            pattern_hits += 1

        is_qr = pattern_hits >= 2 or bool(detected_urls)
        return is_qr, list(set(detected_urls))
    except Exception as exc:
        logger.debug("QR code detection error: %s", exc)
        return bool(detected_urls), detected_urls


def detect_html_smuggling(raw_html: str) -> tuple[bool, list[dict[str, Any]], list[str]]:
    """Scan HTML for client-side JavaScript smuggling techniques and decode embedded payloads."""
    indicators: list[str] = []
    smuggled_payloads: list[dict[str, Any]] = []

    has_blob_url = bool(re.search(r"(?:window\.)?URL\.createObjectURL\s*\(", raw_html, re.IGNORECASE))
    has_ms_save = bool(re.search(r"navigator\.(?:msSaveOrOpenBlob|msSaveBlob)\s*\(", raw_html, re.IGNORECASE))
    has_atob = bool(re.search(r"\batob\s*\(", raw_html))
    has_download_attr = bool(re.search(r'<a\b[^>]*\bdownload\b', raw_html, re.IGNORECASE) or re.search(r'\.download\s*=', raw_html))

    if has_blob_url:
        indicators.append("JavaScript dynamic Blob URL creation observed (URL.createObjectURL)")
    if has_ms_save:
        indicators.append("Legacy IE/Edge automated blob saving method observed (navigator.msSaveBlob)")
    if has_download_attr:
        indicators.append("Hidden anchor programmatic download trigger observed (<a download> or .download=)")

    # 1. Search for data: URIs in HTML or script
    data_uri_matches = re.finditer(
        r'data:(application/[a-z0-9\.\-]+|text/plain|application/octet-stream);base64,([A-Za-z0-9+/=]{60,})',
        raw_html,
        re.IGNORECASE,
    )
    for m in data_uri_matches:
        mime = m.group(1).lower()
        b64_str = m.group(2)
        try:
            decoded = base64.b64decode(b64_str)
            sha256 = hashlib.sha256(decoded).hexdigest()
            md5 = hashlib.md5(decoded, usedforsecurity=False).hexdigest()
            ext = ".bin"
            if decoded.startswith(b"MZ"):
                ext = ".exe"
            elif decoded.startswith(b"\x7fELF"):
                ext = ".elf"
            elif decoded.startswith(b"PK\x03\x04"):
                ext = ".zip"
            elif decoded.startswith(b"7z\xbc\xaf\x27\x1c"):
                ext = ".7z"

            smuggled_payloads.append({
                "type": "data_uri",
                "mime": mime,
                "size_bytes": len(decoded),
                "sha256": sha256,
                "md5": md5,
                "suggested_name": f"smuggled_payload{ext}.malware",
                "is_executable": ext in (".exe", ".elf"),
                "data": decoded,
            })
            indicators.append(f"Decoded embedded Base64 data URI payload ({len(decoded)} bytes, SHA-256: {sha256[:12]}...)")
        except Exception:
            pass

    # 2. Search for large Base64 string literals in script tags
    script_blocks = re.findall(r'<script[^>]*>(.*?)</script>', raw_html, re.DOTALL | re.IGNORECASE)
    for script in script_blocks:
        # Find string literals > 80 chars looking like base64
        b64_candidates = re.findall(r'["\']([A-Za-z0-9+/=]{80,})["\']', script)
        for cand in b64_candidates:
            try:
                decoded = base64.b64decode(cand)
                # Check for magic bytes
                if (
                    decoded.startswith(b"MZ")
                    or decoded.startswith(b"\x7fELF")
                    or decoded.startswith(b"PK\x03\x04")
                    or decoded.startswith(b"7z\xbc\xaf\x27\x1c")
                    or decoded.startswith(b"Rar!\x1a\x07")
                    or b"/bin/sh" in decoded
                    or b"WScript.Shell" in decoded
                ):
                    sha256 = hashlib.sha256(decoded).hexdigest()
                    md5 = hashlib.md5(decoded, usedforsecurity=False).hexdigest()
                    ext = ".bin"
                    if decoded.startswith(b"MZ"):
                        ext = ".exe"
                    elif decoded.startswith(b"\x7fELF"):
                        ext = ".elf"
                    elif decoded.startswith(b"PK\x03\x04"):
                        ext = ".zip"

                    smuggled_payloads.append({
                        "type": "javascript_embedded_base64",
                        "size_bytes": len(decoded),
                        "sha256": sha256,
                        "md5": md5,
                        "suggested_name": f"smuggled_script_payload{ext}.malware",
                        "is_executable": ext in (".exe", ".elf"),
                        "data": decoded,
                    })
                    indicators.append(f"Decoded smuggled binary payload from JavaScript base64 literal ({len(decoded)} bytes)")
            except Exception:
                pass

    has_smuggling = (has_blob_url or has_ms_save or bool(smuggled_payloads)) and (has_download_attr or has_atob or bool(smuggled_payloads))
    return has_smuggling, smuggled_payloads, indicators


def parse_http_redirect_headers(headers_text: str) -> list[RedirectHop]:
    """Parse sequential HTTP status codes and Location headers from cURL headers dump."""
    hops: list[RedirectHop] = []
    current_status = 200
    current_server = ""
    current_location = ""
    hop_num = 1

    lines = headers_text.splitlines()
    for line in lines:
        line_clean = line.strip()
        if not line_clean:
            continue

        status_match = re.match(r"^HTTP/[0-9.]+\s+([0-9]{3})\b", line_clean, re.IGNORECASE)
        if status_match:
            if current_location:
                hops.append(
                    RedirectHop(
                        hop=hop_num,
                        status_code=current_status,
                        location=current_location,
                        server=current_server,
                    )
                )
                hop_num += 1
                current_location = ""
                current_server = ""
            current_status = int(status_match.group(1))
            continue

        if line_clean.lower().startswith("server:"):
            current_server = line_clean.split(":", 1)[1].strip()
            continue

        if line_clean.lower().startswith("location:"):
            current_location = line_clean.split(":", 1)[1].strip()
            continue

    if current_location:
        hops.append(
            RedirectHop(
                hop=hop_num,
                status_code=current_status,
                location=current_location,
                server=current_server,
            )
        )

    return hops


def scan_landing_page(
    html_content: str | bytes,
    headers_text: str = "",
    target_url: str = "",
    favicon_bytes: bytes | None = None,
) -> PhishingAnalysisResult:
    """Inspect landing page DOM, forms, headers, QR codes, HTML smuggling, and favicon."""
    if isinstance(html_content, bytes):
        raw_text = html_content.decode("utf-8", errors="replace")
    else:
        raw_text = html_content or ""

    lower_text = raw_text.lower()
    target_domain = urlparse(target_url).netloc.lower() if target_url else ""

    # 1. Extract Page Title
    title = ""
    title_match = re.search(r"<title[^>]*>(.*?)</title>", raw_text, re.IGNORECASE | re.DOTALL)
    if title_match:
        title = html.unescape(title_match.group(1)).strip()

    # 2. Extract Forms & Input Fields
    forms: list[dict[str, str]] = []
    has_password = False
    has_external_form = False
    indicators: list[str] = []

    if re.search(r'<input[^>]*type=["\']password["\']', raw_text, re.IGNORECASE) or "type=password" in lower_text:
        has_password = True
        indicators.append("Credential harvest input field (<input type='password'>) detected")

    form_matches = re.finditer(r'<form\b([^>]*)>', raw_text, re.IGNORECASE)
    for fm in form_matches:
        attrs = fm.group(1)
        action_match = re.search(r'action=["\']([^"\']*)["\']', attrs, re.IGNORECASE)
        method_match = re.search(r'method=["\']([^"\']*)["\']', attrs, re.IGNORECASE)
        action_val = action_match.group(1).strip() if action_match else ""
        method_val = method_match.group(1).strip().upper() if method_match else "GET"

        forms.append({"action": action_val, "method": method_val})

        if action_val.startswith("http://") or action_val.startswith("https://"):
            action_domain = urlparse(action_val).netloc.lower()
            if target_domain and action_domain and action_domain != target_domain:
                has_external_form = True
                indicators.append(f"Form submission action routes to external host: {action_val}")

    # 3. Parse Redirect Chain
    redirect_chain = parse_http_redirect_headers(headers_text)
    final_url = redirect_chain[-1].location if redirect_chain else target_url

    threat_tags: list[str] = []
    mitre_techniques: list[str] = []
    score = 0

    # 4. Brand Impersonation Heuristics
    title_lower = title.lower()
    for brand, kw_list in SUSPICIOUS_BRANDS.items():
        if any(kw in title_lower or kw in lower_text[:1500] for kw in kw_list):
            clean_brand = brand.lower().replace(" ", "")
            if clean_brand not in target_domain:
                threat_tags.append(f"Phishing.BrandImpersonation.{brand}")
                indicators.append(f"Impersonation of {brand} identity on untrusted domain ({target_domain})")
                score += 25
                if "T1566.002" not in mitre_techniques:
                    mitre_techniques.append("T1566.002")

    # 5. HTML Smuggling Detection
    has_smuggling, smuggled_payloads, smuggling_indicators = detect_html_smuggling(raw_text)
    indicators.extend(smuggling_indicators)
    if has_smuggling:
        threat_tags.append("Phishing.HTMLSmuggling")
        score += 35
        if "T1027.006" not in mitre_techniques:
            mitre_techniques.append("T1027.006")
        if "T1204.002" not in mitre_techniques:
            mitre_techniques.append("T1204.002")

    # 6. QR Code ("Quishing") Detection in HTML images
    has_qr = False
    qr_urls: list[str] = []
    # Check for embedded base64 images in HTML
    img_b64_matches = re.finditer(r'<img[^>]+src=["\']data:image/[^;]+;base64,([A-Za-z0-9+/=]+)["\']', raw_text, re.IGNORECASE)
    for img_m in img_b64_matches:
        try:
            img_bytes = base64.b64decode(img_m.group(1))
            is_qr_found, found_urls = detect_qr_code_in_image(img_bytes)
            if is_qr_found:
                has_qr = True
                qr_urls.extend(found_urls)
                indicators.append("Embedded QR Code (Quishing lure) detected in HTML image")
        except Exception:
            pass

    if has_qr:
        threat_tags.append("Phishing.Quishing")
        score += 30
        if "T1566.002" not in mitre_techniques:
            mitre_techniques.append("T1566.002")

    # 7. Favicon Hashing
    favicon_hashes: dict[str, Any] = {}
    if favicon_bytes:
        favicon_hashes = compute_favicon_hashes(favicon_bytes)
    else:
        # Check for inline base64 favicon in HTML
        icon_m = re.search(r'<link[^>]+rel=["\'](?:shortcut\s+)?icon["\'][^>]+href=["\']data:image/[^;]+;base64,([A-Za-z0-9+/=]+)["\']', raw_text, re.IGNORECASE)
        if icon_m:
            try:
                icon_b = base64.b64decode(icon_m.group(1))
                favicon_hashes = compute_favicon_hashes(icon_b)
            except Exception:
                pass

    if favicon_hashes:
        indicators.append(f"Favicon hashes extracted (MD5: {favicon_hashes.get('md5')}, Murmur3: {favicon_hashes.get('murmur3')})")

    # 8. Phishing Verdict Calculation
    if has_password:
        threat_tags.append("Phishing.CredentialHarvest")
        score += 45
        if "T1566.002" not in mitre_techniques:
            mitre_techniques.append("T1566.002")
        if "T1056.003" not in mitre_techniques:
            mitre_techniques.append("T1056.003")

    if has_external_form:
        threat_tags.append("Phishing.ExternalDataRoute")
        score += 20

    if len(redirect_chain) >= 2:
        threat_tags.append("Web.MultiHopRedirect")
        indicators.append(f"Multi-hop navigation observed ({len(redirect_chain)} redirects)")
        score += 15

    is_phishing = score >= 40 or has_password or has_smuggling
    confidence = 0.95 if (has_password and len(threat_tags) > 1) or has_smuggling else (0.85 if is_phishing else 0.50)

    # Sanitize smuggled payload representation for serialization (remove large data bytes from to_dict)
    cleaned_smuggled = []
    for sp in smuggled_payloads:
        p_copy = dict(sp)
        p_copy.pop("data", None)
        cleaned_smuggled.append(p_copy)

    return PhishingAnalysisResult(
        is_phishing=is_phishing,
        confidence=confidence,
        score=min(100, score),
        target_url=target_url,
        page_title=title,
        final_url=final_url,
        threat_tags=threat_tags,
        mitre_techniques=sorted(list(set(mitre_techniques))),
        redirect_chain=[h.to_dict() for h in redirect_chain],
        has_password_input=has_password,
        has_external_form=has_external_form,
        indicators=indicators,
        extracted_forms=forms,
        has_html_smuggling=has_smuggling,
        smuggled_payloads=cleaned_smuggled,
        has_qr_code=has_qr,
        qr_data=qr_urls,
        favicon_hashes=favicon_hashes,
    )


def generate_url_launcher_script(
    target_url: str,
    client_mode: str = "headless_curl",
) -> str:
    """Generate guest shell script that navigates to URL, captures redirects, and stages outputs."""
    safe_url = target_url.replace('"', '\\"').replace("`", "\\`")

    return f"""#!/bin/sh
# MalVim Automated Web Threat & Phishing Detonation Harness
set +e

TARGET_URL="{safe_url}"
CLIENT_MODE="{client_mode}"
USER_AGENT="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

echo "[*] MalVim Web Threat Detonation Initiated"
echo "[*] Target URL: $TARGET_URL"
echo "[*] Client Mode: $CLIENT_MODE"

mkdir -p /tmp/web_detonation
cd /tmp/web_detonation

# 1. Execute HTTP retrieval following redirects with full header trace (strict CA first, fallback -k if external non-MITM)
if command -v curl >/dev/null 2>&1; then
    echo "[*] Navigating via cURL HTTP client..."
    if ! curl -sL -D /tmp/http_headers.txt \\
        -A "$USER_AGENT" \\
        --connect-timeout 10 \\
        --max-time 30 \\
        "$TARGET_URL" \\
        -o /tmp/landing.html 2>/tmp/curl_err.log; then
        curl -k -sL -D /tmp/http_headers.txt \\
            -A "$USER_AGENT" \\
            --connect-timeout 10 \\
            --max-time 30 \\
            "$TARGET_URL" \\
            -o /tmp/landing.html 2>>/tmp/curl_err.log || true
    fi
elif command -v wget >/dev/null 2>&1; then
    echo "[*] Navigating via Wget HTTP client..."
    wget --no-check-certificate -q -S \\
        --user-agent="$USER_AGENT" \\
        --timeout=15 \\
        "$TARGET_URL" \\
        -O /tmp/landing.html 2>/tmp/http_headers.txt || true
else
    echo "[!] No HTTP client found in guest!" >&2
fi

# 2. Render URL visually inside guest X11 browser on DISPLAY=:0 when desktop is available
BROWSER_BIN=""
for cand in chromium-browser chromium surf netsurf-gtk netsurf epiphany-browser; do
    if command -v "$cand" >/dev/null 2>&1; then
        BROWSER_BIN="$cand"
        break
    fi
done

if [ -n "$BROWSER_BIN" ] && [ "$CLIENT_MODE" != "curl_only" ]; then
    for _wait_x in $(seq 1 16); do
        [ -S /tmp/.X11-unix/X0 ] && break
        sleep 0.5
    done
    if [ -S /tmp/.X11-unix/X0 ]; then
        sysctl -w vm.overcommit_memory=1 >/dev/null 2>&1 || true
        export HOME=/root
        export DISPLAY=:0
        export XDG_CONFIG_HOME=/root/.config
        export XDG_CACHE_HOME=/tmp/xdg_cache
        mkdir -p /tmp/chromium_profile /tmp/xdg_cache 2>/dev/null || true
        CA_TRUST_FLAG="--ignore-certificate-errors"
        for _ca in /usr/local/share/ca-certificates/malvim-ca.crt /etc/ssl/certs/malvim-ca.pem; do
            if [ -s "$_ca" ] && command -v openssl >/dev/null 2>&1; then
                _spki=$(openssl x509 -in "$_ca" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null | openssl dgst -sha256 -binary 2>/dev/null | base64 2>/dev/null | tr -d '\\n')
                if [ -n "$_spki" ]; then
                    CA_TRUST_FLAG="--ignore-certificate-errors-spki-list=$_spki"
                    break
                fi
            fi
        done
        case "$BROWSER_BIN" in
            chromium*)
                HOME=/root DISPLAY=:0 "$BROWSER_BIN" \\
                    --ozone-platform=x11 \\
                    --no-sandbox \\
                    --test-type \\
                    --disable-dev-shm-usage \\
                    --disable-gpu \\
                    --use-gl=disabled \\
                    --disable-features=Vulkan,CalculateNativeWinOcclusion \\
                    --no-proxy-server \\
                    --password-store=basic \\
                    --disable-extensions \\
                    --renderer-process-limit=1 \\
                    --disable-background-networking \\
                    --no-first-run \\
                    --no-default-browser-check \\
                    "$CA_TRUST_FLAG" \\
                    --user-agent="$USER_AGENT" \\
                    --window-size=1260,780 \\
                    --window-position=0,0 \\
                    --start-maximized \\
                    --user-data-dir=/tmp/chromium_profile \\
                    "$TARGET_URL" >/tmp/browser.log 2>&1 &
                ;;
            surf*)
                HOME=/root DISPLAY=:0 \\
                    WEBKIT_DISABLE_COMPOSITING_MODE=1 \\
                    WEBKIT_DISABLE_DMABUF_RENDERER=1 \\
                    LIBGL_ALWAYS_SOFTWARE=1 \\
                    nohup "$BROWSER_BIN" "$TARGET_URL" >/tmp/browser.log 2>&1 &
                ;;
            *)
                HOME=/root DISPLAY=:0 "$BROWSER_BIN" "$TARGET_URL" >/tmp/browser.log 2>&1 &
                ;;
        esac
        echo "[+] Launched GUI browser ($BROWSER_BIN) on DISPLAY=:0 -> $TARGET_URL"
    fi
fi

# 3. Check if response is a binary or script payload (Drive-by download)
if [ -s /tmp/landing.html ]; then
    HEAD_MAGIC=$(head -c 4 /tmp/landing.html 2>/dev/null)
    case "$HEAD_MAGIC" in
        *ELF*|MZ*|'#!'*)
            echo "[!] URL resulted in direct binary or shell payload! Staging for in-flight scanner..."
            cp /tmp/landing.html /tmp/downloaded_payload.bin
            chmod +x /tmp/downloaded_payload.bin
            ;;
    esac
fi

echo "[+] Web analysis navigation cycle complete."
sleep 1
"""
