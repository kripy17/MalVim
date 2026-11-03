#!/usr/bin/env python3
"""MalVim Windows Unattended Setup OEMDRV ISO Builder.

Builds an ISO9660 volume labeled 'OEMDRV' containing Autounattend.xml and provisioning
scripts for automated, unattended Windows 10/11 guest setup.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys


def build_unattend_iso(output_iso: Path | str, source_dir: Path | str) -> Path:
    """Build an OEMDRV ISO containing files from source_dir."""
    output_path = Path(output_iso).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    source_p = Path(source_dir).resolve()

    if not source_p.is_dir():
        raise FileNotFoundError(f"Source directory not found: {source_p}")

    # 1. Try pycdlib (Python ISO builder)
    try:
        import pycdlib  # type: ignore

        iso = pycdlib.PyCdlib()
        iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="OEMDRV")

        for f in sorted(source_p.iterdir()):
            if f.is_file():
                stem = f.stem.replace(".", "_")[:8].upper()
                ext = f.suffix[1:4].upper() if f.suffix else ""
                iso_name = f"{stem}.{ext}" if ext else stem
                iso.add_file(
                    str(f),
                    f"/{iso_name};1",
                    joliet_path=f"/{f.name}",
                    rr_name=f.name,
                )

        iso.write(str(output_path))
        iso.close()
        return output_path
    except ImportError:
        pass
    except Exception as exc:
        print(f"pycdlib failed: {exc}, checking external tools...", file=sys.stderr)

    # 2. Try external ISO creation tools
    for cmd in ("genisoimage", "mkisofs", "xorrisofs"):
        try:
            res = subprocess.run(
                [
                    cmd,
                    "-J",
                    "-r",
                    "-V",
                    "OEMDRV",
                    "-o",
                    str(output_path),
                    str(source_p),
                ],
                capture_output=True,
                check=False,
            )
            if res.returncode == 0 and output_path.exists():
                return output_path
        except FileNotFoundError:
            continue

    raise RuntimeError(
        "Failed to generate OEMDRV ISO: pycdlib and CLI tools (genisoimage, mkisofs) are unavailable."
    )


def main():
    script_dir = Path(__file__).resolve().parent
    default_out = script_dir / "images" / "unattend.iso"
    default_src = script_dir / "provision_windows"

    out = Path(sys.argv[1]) if len(sys.argv) > 1 else default_out
    src = Path(sys.argv[2]) if len(sys.argv) > 2 else default_src

    iso_path = build_unattend_iso(out, src)
    print(f"[✓] Successfully built OEMDRV unattended ISO at {iso_path} ({iso_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
