"""OpenWare Automated Keyframe OCR Engine.

Executes asynchronous visual text extraction over captured desktop keyframes
using Tesseract OCR. Indexes visual text on screen to make visual ransomware notes,
terminal commands, error dialogs, and phishing portals searchable on the timeline scrubber.
"""

from __future__ import annotations

import asyncio
import logging
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

logger = logging.getLogger("openware.analysis.ocr")

TESSERACT_BIN = shutil.which("tesseract") or "/usr/bin/tesseract"


class KeyframeOcrEngine:
    """Extracts and indexes visual text from PNG screenshots via Tesseract OCR."""

    @classmethod
    async def ocr_image(cls, image_path: Path | str, timeout_sec: float = 10.0) -> str:
        """Run asynchronous OCR over target image file and return sanitized text."""
        img_p = Path(image_path)
        if not img_p.exists():
            return ""

        if not Path(TESSERACT_BIN).exists():
            logger.debug("Tesseract binary not found at %s; skipping OCR", TESSERACT_BIN)
            return ""

        try:
            proc = await asyncio.create_subprocess_exec(
                TESSERACT_BIN,
                str(img_p.resolve()),
                "stdout",
                "--psm",
                "6",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
            raw_text = stdout_bytes.decode("utf-8", errors="replace")
            return cls.sanitize_text(raw_text)
        except asyncio.TimeoutError:
            logger.warning("OCR timed out after %.1fs for image %s", timeout_sec, img_p.name)
            try:
                proc.kill()
            except Exception:
                pass
            return ""
        except Exception as err:
            logger.debug("OCR extraction failed for %s: %s", img_p.name, err)
            return ""

    @classmethod
    def ocr_image_sync(cls, image_path: Path | str, timeout_sec: float = 10.0) -> str:
        """Synchronous OCR helper for offline scripts and synchronous test harnesses."""
        img_p = Path(image_path)
        if not img_p.exists() or not Path(TESSERACT_BIN).exists():
            return ""

        try:
            res = subprocess.run(
                [TESSERACT_BIN, str(img_p.resolve()), "stdout", "--psm", "6"],
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
            return cls.sanitize_text(res.stdout)
        except Exception as err:
            logger.debug("Synchronous OCR failed for %s: %s", img_p.name, err)
            return ""

    @classmethod
    def sanitize_text(cls, raw: str) -> str:
        """Sanitize raw OCR output into clean, printable lines."""
        if not raw:
            return ""
        # Remove control characters except tab and newline
        cleaned = re.sub(r"[^\x20-\x7E\t\n]", " ", raw)
        lines = [line.strip() for line in cleaned.splitlines()]
        # Filter out empty lines
        clean_lines = [l for l in lines if l]
        return "\n".join(clean_lines)

    @classmethod
    def search_keyframes(
        cls,
        keyframes: list[dict[str, Any]],
        query: str,
        snippet_radius: int = 40,
    ) -> list[dict[str, Any]]:
        """Search keyframe OCR text and labels, returning matching timestamps and text snippets."""
        if not query or not query.strip():
            return []

        q_lower = query.strip().lower()
        matches: list[dict[str, Any]] = []

        for idx, kf in enumerate(keyframes):
            ocr_text = kf.get("ocr_text", "")
            label = kf.get("label", "")
            full_searchable = f"{label}\n{ocr_text}"

            pos = full_searchable.lower().find(q_lower)
            if pos != -1:
                start = max(0, pos - snippet_radius)
                end = min(len(full_searchable), pos + len(q_lower) + snippet_radius)
                snippet = full_searchable[start:end].replace("\n", " ").strip()
                if start > 0:
                    snippet = f"...{snippet}"
                if end < len(full_searchable):
                    snippet = f"{snippet}..."

                matches.append({
                    "index": kf.get("index", idx),
                    "relative_sec": kf.get("relative_sec", 0.0),
                    "label": label,
                    "matched_snippet": snippet,
                    "ocr_text": ocr_text,
                    "data_url": kf.get("data_url") or kf.get("data_uri", ""),
                })

        return matches
