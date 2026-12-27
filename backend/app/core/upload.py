"""Shared bounded upload streaming and filename sanitization helpers."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request, status

from .config import settings

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_HTTP_413 = getattr(status, "HTTP_413_CONTENT_TOO_LARGE", 413)


def sanitize_upload_filename(raw_name: str | None, default: str = "sample.bin") -> str:
    """Normalize an untrusted upload or archive entry name down to a safe single basename.

    Strips path prefixes (POSIX and Windows), control characters, and traversal segments
    such as '.' or '..', falling back cleanly to `default`.
    """
    cleaned = _CONTROL_CHARS_RE.sub("", (raw_name or "")).strip()
    if cleaned:
        cleaned = cleaned.replace("\\", "/")
        candidate = Path(cleaned).name.strip()
    else:
        candidate = ""

    if not candidate or candidate in (".", ".."):
        return default

    if len(candidate) > 255:
        suffix = Path(candidate).suffix[:32]
        stem = candidate[: 255 - len(suffix)]
        candidate = f"{stem}{suffix}"

    return candidate


async def read_bounded_upload(
    file: Any,
    max_bytes: int | None = None,
    *,
    label: str = "Uploaded file",
    chunk_size: int = 1024 * 1024,
) -> bytes:
    """Stream an UploadFile in bounded chunks, aborting immediately with HTTP 413 if limit exceeded."""
    limit = int(settings.MAX_SAMPLE_UPLOAD_BYTES if max_bytes is None else max_bytes)
    declared_size = getattr(file, "size", None)
    if isinstance(declared_size, int) and declared_size > limit:
        raise HTTPException(
            status_code=_HTTP_413,
            detail=f"{label} exceeds maximum allowed size ({limit} bytes)",
        )

    chunks: list[bytes] = []
    total = 0
    step = max(1, min(chunk_size, limit + 1))

    while True:
        chunk = await file.read(step)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise HTTPException(
                status_code=_HTTP_413,
                detail=f"{label} exceeds maximum allowed size ({limit} bytes)",
            )
        chunks.append(chunk)

    return b"".join(chunks)


async def read_bounded_request_body(
    request: Request,
    max_bytes: int | None = None,
    *,
    label: str = "Request payload",
) -> bytes:
    """Stream a raw HTTP request body cleanly while enforcing a strict maximum byte ceiling."""
    limit = int(settings.MAX_SAMPLE_UPLOAD_BYTES if max_bytes is None else max_bytes)
    raw_len = request.headers.get("content-length")
    if raw_len:
        try:
            if int(raw_len) > limit:
                raise HTTPException(
                    status_code=_HTTP_413,
                    detail=f"{label} exceeds maximum allowed size ({limit} bytes)",
                )
        except ValueError:
            pass

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > limit:
            raise HTTPException(
                status_code=_HTTP_413,
                detail=f"{label} exceeds maximum allowed size ({limit} bytes)",
            )
        chunks.append(chunk)

    return b"".join(chunks)
