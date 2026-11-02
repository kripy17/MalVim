"""Unit and Integration Tests for Copy-on-Write (COW) Overlay Mechanics."""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from app.hypervisor.overlay import (
    OverlayError,
    cleanup_cow_overlay,
    create_cow_overlay,
    enforce_base_image_readonly,
    inspect_overlay,
)


@pytest.fixture
def temp_workspace():
    """Create an isolated temporary directory for disk image operations."""
    tmpdir = Path(tempfile.mkdtemp(prefix="malvim_test_overlay_"))
    yield tmpdir
    shutil.rmtree(tmpdir, ignore_errors=True)


@pytest.fixture
def golden_base_image(temp_workspace: Path) -> Path:
    """Create a minimal 100MB sparse qcow2 base image."""
    base_img = temp_workspace / "base_linux.qcow2"
    subprocess.run(
        ["qemu-img", "create", "-f", "qcow2", str(base_img), "100M"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    enforce_base_image_readonly(base_img)
    return base_img


def test_overlay_creation_timing(golden_base_image: Path, temp_workspace: Path):
    """Verify that COW overlay creation completes in under 2 seconds (sub-50ms target)."""
    overlay_path = temp_workspace / "sessions" / "sess_test1" / "overlay.qcow2"

    created_path, elapsed_ms = create_cow_overlay(
        base_image=golden_base_image,
        overlay_path=overlay_path,
    )

    assert created_path.exists()
    assert created_path == overlay_path
    # Architecture requirement: Sub-2-second branching (typically < 30ms)
    assert elapsed_ms < 2000.0, f"COW creation took {elapsed_ms}ms, exceeding 2000ms limit"


def test_overlay_backing_metadata(golden_base_image: Path, temp_workspace: Path):
    """Verify that qemu-img inspects and confirms the backing file association."""
    overlay_path = temp_workspace / "sessions" / "sess_test2" / "overlay.qcow2"
    create_cow_overlay(base_image=golden_base_image, overlay_path=overlay_path)

    metadata = inspect_overlay(overlay_path)
    assert "file format" in metadata
    assert metadata["file format"] == "qcow2"
    assert "backing file" in metadata
    assert golden_base_image.name in metadata["backing file"]


def test_base_image_immutability(golden_base_image: Path, temp_workspace: Path):
    """Verify Tenet 3: Base image remains read-only and is never altered by session writes."""
    initial_stat = golden_base_image.stat()

    overlay_path = temp_workspace / "sessions" / "sess_test3" / "overlay.qcow2"
    create_cow_overlay(base_image=golden_base_image, overlay_path=overlay_path)

    # Perform a mutation inside the overlay file
    with open(overlay_path, "ab") as f:
        f.write(b"\x00" * 4096)

    # Base image stat must remain identical
    current_stat = golden_base_image.stat()
    assert current_stat.st_mtime == initial_stat.st_mtime
    assert current_stat.st_size == initial_stat.st_size
    # Read-only permissions enforced (not writable)
    assert not (current_stat.st_mode & 0o222)


def test_cleanup_removes_overlay(golden_base_image: Path, temp_workspace: Path):
    """Verify cleanup_cow_overlay unlinks overlay and deletes session directory."""
    session_dir = temp_workspace / "sessions" / "sess_test4"
    overlay_path = session_dir / "overlay.qcow2"
    create_cow_overlay(base_image=golden_base_image, overlay_path=overlay_path)

    assert overlay_path.exists()
    assert session_dir.exists()

    cleanup_cow_overlay(overlay_path, remove_parent_dir=True)

    assert not overlay_path.exists()
    assert not session_dir.exists()


def test_missing_base_image_raises_error(temp_workspace: Path):
    """Verify FileNotFoundError is raised when base image is missing."""
    non_existent = temp_workspace / "ghost_base.qcow2"
    overlay_path = temp_workspace / "overlay.qcow2"

    with pytest.raises(FileNotFoundError):
        create_cow_overlay(base_image=non_existent, overlay_path=overlay_path)
