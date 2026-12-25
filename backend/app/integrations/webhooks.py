"""MalVim Automated SOAR & SIEM Webhook Dispatcher.

Formats and dispatches real-time incident alerts to external SOAR / SIEM endpoints
(Slack, Discord, Splunk, Elastic, generic HTTPS webhooks) upon detonation completion.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import Any
from urllib.parse import urlparse

import httpx

from ..core.config import settings
from ..db.vault import VaultEntry
from .soar_forwarders import _validate_url

logger = logging.getLogger("malvim.integrations.webhooks")


class WebhookDispatcher:
    """Format and dispatch asynchronous incident response webhooks."""

    @staticmethod
    def detect_format(webhook_url: str, override_format: str | None = None) -> str:
        """Infer target webhook format from destination URL or configured override."""
        if override_format and override_format != "auto":
            return override_format.lower()

        url_lower = webhook_url.lower()
        if "hooks.slack.com" in url_lower:
            return "slack"
        if "discord.com/api/webhooks" in url_lower or "discordapp.com/api/webhooks" in url_lower:
            return "discord"
        return "slack"

    @classmethod
    def format_slack(cls, entry: VaultEntry | dict[str, Any]) -> dict[str, Any]:
        """Generate Slack incoming webhook payload with rich attachment cards."""
        e = entry.to_dict() if isinstance(entry, VaultEntry) else entry
        score = e.get("verdict_score", 0)
        sev = str(e.get("verdict_severity", "CLEAN")).upper()

        if sev == "MALICIOUS":
            color = "#ef4444"
            icon = "🚨"
        elif sev == "SUSPICIOUS":
            color = "#f59e0b"
            icon = "⚠️"
        else:
            color = "#10b981"
            icon = "🛡️"

        sample_name = e.get("sample_name", "unknown_sample")
        sha256 = e.get("sample_sha256", "N/A")
        os_prof = e.get("os_profile", "linux_alpine")
        rat = e.get("detected_rat", "") or "None"

        techs = e.get("mitre_techniques", [])
        tech_list = [f"{t.get('id', '')} ({t.get('name', '')})" for t in techs[:4]]
        tech_str = ", ".join(tech_list) if tech_list else "None detected"

        sigs = e.get("detected_signatures", [])
        sig_str = "\n".join([f"• {s}" for s in sigs[:5]]) if sigs else "Baseline clean"

        fields = [
            {"title": "Verdict", "value": f"*{score}/100 {sev}*", "short": True},
            {"title": "OS Profile", "value": f"`{os_prof}`", "short": True},
            {"title": "Family / RAT", "value": f"`{rat}`", "short": True},
            {"title": "Confidence", "value": f"{int(e.get('verdict_confidence', 1.0) * 100)}%", "short": True},
            {"title": "SHA-256", "value": f"`{sha256}`", "short": False},
            {"title": "MITRE Techniques", "value": tech_str, "short": False},
            {"title": "Detected Signatures", "value": sig_str, "short": False},
        ]

        return {
            "text": f"{icon} *MalVim Detonation Alert*: `{sample_name}` marked *{sev}* ({score}/100)",
            "attachments": [
                {
                    "color": color,
                    "title": f"Forensic Analysis: {sample_name}",
                    "fields": fields,
                    "footer": "MalVim Threat Intelligence Platform",
                    "ts": int(e.get("created_at", 0)),
                }
            ],
        }

    @classmethod
    def format_discord(cls, entry: VaultEntry | dict[str, Any]) -> dict[str, Any]:
        """Generate Discord webhook embed payload."""
        e = entry.to_dict() if isinstance(entry, VaultEntry) else entry
        score = e.get("verdict_score", 0)
        sev = str(e.get("verdict_severity", "CLEAN")).upper()

        if sev == "MALICIOUS":
            color = 15680580  # #ef4444
            icon = "🚨"
        elif sev == "SUSPICIOUS":
            color = 16096779  # #f59e0b
            icon = "⚠️"
        else:
            color = 1096065   # #10b981
            icon = "🛡️"

        sample_name = e.get("sample_name", "unknown_sample")
        sha256 = e.get("sample_sha256", "N/A")
        os_prof = e.get("os_profile", "linux_alpine")
        rat = e.get("detected_rat", "") or "None"

        techs = e.get("mitre_techniques", [])
        tech_list = [f"{t.get('id', '')} ({t.get('name', '')})" for t in techs[:4]]
        tech_str = ", ".join(tech_list) if tech_list else "None"

        sigs = e.get("detected_signatures", [])
        sig_str = "\n".join([f"• {s}" for s in sigs[:4]]) if sigs else "None"

        fields = [
            {"name": "Verdict", "value": f"**{score}/100 {sev}**", "inline": True},
            {"name": "OS", "value": f"`{os_prof}`", "inline": True},
            {"name": "Family", "value": f"`{rat}`", "inline": True},
            {"name": "SHA-256", "value": f"`{sha256}`", "inline": False},
            {"name": "MITRE ATT&CK", "value": tech_str, "inline": False},
            {"name": "Top Signatures", "value": sig_str, "inline": False},
        ]

        return {
            "content": f"{icon} **MalVim Detonation Completed**: `{sample_name}`",
            "embeds": [
                {
                    "title": f"Analysis Report: {sample_name}",
                    "color": color,
                    "fields": fields,
                    "footer": {"text": "MalVim Out-of-Band Malware Sandbox"},
                }
            ],
        }

    @classmethod
    def format_siem(cls, entry: VaultEntry | dict[str, Any]) -> dict[str, Any]:
        """Generate SIEM / Splunk / Elastic event JSON payload."""
        e = entry.to_dict() if isinstance(entry, VaultEntry) else entry
        return {
            "source": "malvim",
            "sourcetype": "malware_detonation",
            "timestamp": e.get("created_at"),
            "event": {
                "session_id": e.get("session_id"),
                "created_at_iso": e.get("created_at_iso"),
                "sample": {
                    "name": e.get("sample_name"),
                    "sha256": e.get("sample_sha256"),
                    "md5": e.get("sample_md5"),
                    "size_bytes": e.get("sample_size"),
                    "os_profile": e.get("os_profile"),
                },
                "verdict": {
                    "score": e.get("verdict_score"),
                    "severity": e.get("verdict_severity"),
                    "confidence": e.get("verdict_confidence"),
                    "detected_rat": e.get("detected_rat"),
                    "detected_signatures": e.get("detected_signatures", []),
                    "mitre_techniques": e.get("mitre_techniques", []),
                },
                "iocs": e.get("ioc_summary", {}),
                "events_count": e.get("events_count", 0),
                "network_sinks_count": e.get("network_sinks_count", 0),
            },
        }

    @classmethod
    def build_payload(
        cls,
        entry: VaultEntry | dict[str, Any],
        format_type: str = "slack",
    ) -> dict[str, Any]:
        """Build the appropriate dictionary payload for format_type."""
        fmt = format_type.lower()
        if fmt == "discord":
            return cls.format_discord(entry)
        if fmt == "siem" or fmt == "splunk":
            return cls.format_siem(entry)
        return cls.format_slack(entry)

    @classmethod
    async def send_webhook(
        cls,
        entry: VaultEntry | dict[str, Any],
        webhook_url: str | None = None,
        format_type: str | None = None,
        raise_on_invalid: bool = False,
    ) -> bool:
        """Send formatted webhook HTTP POST request asynchronously.

        Enforces SSRF validation via `_validate_url()` and disables HTTP redirects.
        Logs destination hostname only (never tokens or secret webhook paths).
        """
        url = (webhook_url or settings.WEBHOOK_URL or "").strip()
        if not url:
            if raise_on_invalid:
                raise ValueError("Webhook URL is required")
            logger.debug("No webhook URL configured; skipping dispatch.")
            return False

        safe_host = urlparse(url).hostname or "<invalid>"
        try:
            _validate_url(url)
        except ValueError as val_err:
            logger.warning("Blocked outbound SOAR webhook to host '%s': %s", safe_host, val_err)
            if raise_on_invalid:
                raise
            return False

        fmt = cls.detect_format(url, format_type or settings.WEBHOOK_FORMAT)
        payload = cls.build_payload(entry, fmt)

        try:
            async with httpx.AsyncClient(timeout=6.0, follow_redirects=False) as client:
                resp = await client.post(
                    url,
                    json=payload,
                    headers={"Content-Type": "application/json"},
                )
                if resp.status_code in (200, 204):
                    logger.info("Successfully dispatched SOAR webhook to host '%s' (HTTP %d)", safe_host, resp.status_code)
                    return True
                logger.warning(
                    "SOAR webhook to host '%s' returned non-success HTTP %d: %s",
                    safe_host,
                    resp.status_code,
                    resp.text[:200],
                )
                return False
        except Exception as err:
            logger.warning("Failed to dispatch SOAR webhook to host '%s': %s", safe_host, err)
            return False

    @classmethod
    def dispatch_async(
        cls,
        entry: VaultEntry | dict[str, Any],
        webhook_url: str | None = None,
        format_type: str | None = None,
    ) -> asyncio.Task | None:
        """Schedule webhook dispatch in background without awaiting."""
        try:
            loop = asyncio.get_running_loop()
            return loop.create_task(cls.send_webhook(entry, webhook_url, format_type))
        except RuntimeError:
            return None
