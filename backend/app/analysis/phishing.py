"""MalVim Web Threat & Phishing Detonation Engine.

Analyzes URL landing pages, HTTP redirect chains, credential harvesters,
and automated secondary payload downloads.
"""

from __future__ import annotations

import html
import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlparse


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

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SUSPICIOUS_BRANDS: dict[str, list[str]] = {
    "Microsoft": ["microsoft", "office 365", "office365", "outlook", "onedrive", "sharepoint", "azure"],
    "Google": ["google", "gmail", "google docs", "google drive", "google workspace"],
    "Apple": ["apple id", "icloud", "apple account"],
    "Financial": ["paypal", "bank of america", "wells fargo", "chase", "citibank"],
    "DocuSign": ["docusign", "sign document", "secure document review"],
}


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

        # Detect HTTP status line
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

        # Detect Server header
        if line_clean.lower().startswith("server:"):
            current_server = line_clean.split(":", 1)[1].strip()
            continue

        # Detect Location header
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
) -> PhishingAnalysisResult:
    """Inspect landing page DOM, form targets, and headers for phishing heuristics."""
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

    # Check password input
    if re.search(r'<input[^>]*type=["\']password["\']', raw_text, re.IGNORECASE) or "type=password" in lower_text:
        has_password = True
        indicators.append("Credential harvest input field (<input type='password'>) detected")

    # Form extraction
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
            # Check if domain actually belongs to brand
            clean_brand = brand.lower().replace(" ", "")
            if clean_brand not in target_domain:
                threat_tags.append(f"Phishing.BrandImpersonation.{brand}")
                indicators.append(f"Impersonation of {brand} identity on untrusted domain ({target_domain})")
                score += 25
                if "T1566.002" not in mitre_techniques:
                    mitre_techniques.append("T1566.002")

    # 5. Phishing Verdict Calculation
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

    is_phishing = score >= 40 or has_password
    confidence = 0.95 if has_password and len(threat_tags) > 1 else (0.85 if is_phishing else 0.50)

    return PhishingAnalysisResult(
        is_phishing=is_phishing,
        confidence=confidence,
        score=min(100, score),
        target_url=target_url,
        page_title=title,
        final_url=final_url,
        threat_tags=threat_tags,
        mitre_techniques=mitre_techniques,
        redirect_chain=[h.to_dict() for h in redirect_chain],
        has_password_input=has_password,
        has_external_form=has_external_form,
        indicators=indicators,
        extracted_forms=forms,
    )


def generate_url_launcher_script(
    target_url: str,
    client_mode: str = "headless_curl",
) -> str:
    """Generate guest shell script that navigates to URL, captures redirects, and stages outputs."""
    # Escape double quotes and backticks in URL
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

# 1. Execute HTTP retrieval following redirects with full header trace
if command -v curl >/dev/null 2>&1; then
    echo "[*] Navigating via cURL HTTP client..."
    curl -k -sL -D /tmp/http_headers.txt \\
        -A "$USER_AGENT" \\
        --connect-timeout 10 \\
        --max-time 30 \\
        "$TARGET_URL" \\
        -o /tmp/landing.html 2>/tmp/curl_err.log || true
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

# 2. Check if response is a binary or script payload (Drive-by download)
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
