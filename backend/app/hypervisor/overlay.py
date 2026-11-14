"""Copy-on-Write (COW) Overlay Manager for Disposable Virtual Machine Sessions.

Enforces MalVim Tenet 3:
- Golden base image (`base_linux.qcow2`) remains strictly read-only on disk.
- Every session branches via lightweight `qcow2` overlay.
- Instant sub-2-second branching with zero cross-session contamination.
- Overlays are destroyed immediately on session teardown.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import time
from pathlib import Path

logger = logging.getLogger("malvim.hypervisor.overlay")


class OverlayError(Exception):
    """Raised when an operation on a qcow2 overlay fails."""


def enforce_base_image_readonly(base_image: Path) -> None:
    """Set the golden base image to strict read-only permissions (0444)."""
    if not base_image.exists():
        raise FileNotFoundError(f"Golden base image does not exist: {base_image}")
    try:
        current_mode = base_image.stat().st_mode
        # Mask off write bits (user, group, other)
        ro_mode = current_mode & ~0o222
        os.chmod(base_image, ro_mode)
        logger.info("Enforced read-only mode (0444) on golden base image: %s", base_image)
    except OSError as err:
        logger.warning("Failed to chmod read-only on base image %s: %s", base_image, err)


def create_cow_overlay(
    base_image: Path,
    overlay_path: Path,
    qemu_img_bin: str = "qemu-img",
) -> tuple[Path, float]:
    """Fast-create a temporary copy-on-write qcow2 overlay backed by base_image.

    Executes:
        qemu-img create -f qcow2 -b <base_image> -F qcow2 <overlay_path>

    Returns:
        tuple of (overlay_path, creation_time_ms)

    Raises:
        OverlayError: If creation fails or times out.
    """
    if not base_image.exists():
        raise FileNotFoundError(f"Base image not found at {base_image}")

    overlay_path.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        qemu_img_bin,
        "create",
        "-f",
        "qcow2",
        "-b",
        str(base_image.resolve()),
        "-F",
        "qcow2",
        str(overlay_path.resolve()),
    ]

    logger.debug("Executing COW overlay creation: %s", " ".join(cmd))
    t0 = time.perf_counter()

    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5.0,
            check=False,
        )
    except subprocess.TimeoutExpired as err:
        raise OverlayError(f"qemu-img timed out after 5.0s creating {overlay_path}") from err
    except FileNotFoundError as err:
        raise OverlayError(f"qemu-img binary not found at '{qemu_img_bin}'") from err

    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if proc.returncode != 0:
        raise OverlayError(
            f"qemu-img create failed (exit {proc.returncode}): {proc.stderr.strip()}"
        )

    if not overlay_path.exists():
        raise OverlayError(f"qcow2 overlay was reported created but does not exist at {overlay_path}")

    logger.info(
        "COW overlay created successfully at %s in %.2f ms",
        overlay_path,
        elapsed_ms,
    )
    return overlay_path, elapsed_ms


def create_child_fork_overlay(
    parent_overlay: Path,
    child_overlay: Path,
    qemu_img_bin: str = "qemu-img",
) -> tuple[Path, float]:
    """Fast-create a child copy-on-write qcow2 overlay chained to parent_overlay.

    Executes:
        qemu-img create -f qcow2 -b <parent_overlay> -F qcow2 <child_overlay>

    Provides instant mid-run branching with zero data copy, preserving parent overlay immutability.

    Returns:
        tuple of (child_overlay, creation_time_ms)

    Raises:
        OverlayError: If creation fails or times out.
        FileNotFoundError: If parent_overlay does not exist.
    """
    if not parent_overlay.exists():
        raise FileNotFoundError(f"Parent overlay not found at {parent_overlay}")

    child_overlay.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        qemu_img_bin,
        "create",
        "-f",
        "qcow2",
        "-b",
        str(parent_overlay.resolve()),
        "-F",
        "qcow2",
        str(child_overlay.resolve()),
    ]

    logger.debug("Executing child fork COW overlay creation: %s", " ".join(cmd))
    t0 = time.perf_counter()

    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5.0,
            check=False,
        )
    except subprocess.TimeoutExpired as err:
        raise OverlayError(f"qemu-img timed out after 5.0s creating fork overlay {child_overlay}") from err
    except FileNotFoundError as err:
        raise OverlayError(f"qemu-img binary not found at '{qemu_img_bin}'") from err

    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if proc.returncode != 0:
        raise OverlayError(
            f"qemu-img create child fork failed (exit {proc.returncode}): {proc.stderr.strip()}"
        )

    if not child_overlay.exists():
        raise OverlayError(f"Child fork qcow2 overlay reported created but missing at {child_overlay}")

    logger.info(
        "Child fork COW overlay created successfully at %s (chained to %s) in %.2f ms",
        child_overlay,
        parent_overlay.name,
        elapsed_ms,
    )
    return child_overlay, elapsed_ms


def inspect_overlay(overlay_path: Path, qemu_img_bin: str = "qemu-img") -> dict[str, str]:
    """Inspect qcow2 metadata to verify backing file association."""
    if not overlay_path.exists():
        raise FileNotFoundError(f"Overlay does not exist: {overlay_path}")

    cmd = [qemu_img_bin, "info", str(overlay_path.resolve())]
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=5.0,
        check=False,
    )
    if proc.returncode != 0:
        raise OverlayError(f"qemu-img info failed: {proc.stderr.strip()}")

    info: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()
    return info


def cleanup_cow_overlay(overlay_path: Path, remove_parent_dir: bool = True) -> None:
    """Unlink temporary copy-on-write overlay file and discard all mutations."""
    if overlay_path.exists():
        try:
            overlay_path.unlink()
            logger.info("Unlinked ephemeral COW overlay: %s", overlay_path)
        except OSError as err:
            logger.warning("Failed to unlink overlay %s: %s", overlay_path, err)

    if remove_parent_dir:
        parent = overlay_path.parent
        if parent.exists() and parent.is_dir():
            try:
                shutil.rmtree(parent, ignore_errors=True)
                logger.info("Removed temporary session directory: %s", parent)
            except OSError as err:
                logger.warning("Failed to remove session dir %s: %s", parent, err)
