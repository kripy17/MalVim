"""MalVim Archive & Container Exploit Harness.

Extracts .zip, .7z, .rar, .tar, .gz, .cab, and disk containers (.iso, .vhd, .img):
- Automatic brute-forcing with common malware passwords (infected, malware, 1234, etc.)
- Strict zip bomb defenses (250MB size cap, 500 file limit, depth 5 limit)
- Path traversal sanitization (rejection of ../ and absolute paths)
- Strip executable permissions (0o644) and defang filenames with .malware
- Container inspection for Mark-of-the-Web (MOTW) bypass vectors (T1553.005)
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger("malvim.analysis.archive_extractor")

COMMON_PASSWORDS = [
    "",
    "infected",
    "malware",
    "1234",
    "password",
    "123456",
    "123",
    "pass",
    "pwd",
    "2024",
    "2025",
    "2026",
    "openware",
    "sample",
    "secret",
]

MAX_EXTRACTED_SIZE = 250 * 1024 * 1024  # 250 MB
MAX_EXTRACT_SIZE_BYTES = 250 * 1024 * 1024  # 250 MB alias
MAX_FILE_COUNT = 1000
MAX_RECURSION_DEPTH = 5
SUBPROCESS_TIMEOUT_SEC = 10.0

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".wsf",
    ".sh", ".elf", ".bin", ".msi", ".jar", ".cpl", ".sys", ".com", ".py",
}

DANGEROUS_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".wsf",
    ".iso", ".img", ".vhd", ".lnk", ".docm", ".xlsm", ".pptm", ".rtf",
    ".msi", ".jar", ".cpl", ".sys",
}

CONTAINER_EXTENSIONS = {".iso", ".vhd", ".img"}


@dataclass
class ArchiveEntry:
    """Metadata for an entry within an archive."""

    filename: str
    size_bytes: int
    compressed_bytes: int = 0
    is_executable: bool = False
    is_recommended: bool = False
    is_directory: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ArchiveInspectionResult:
    """Result of inspecting an archive before detonation."""

    is_archive: bool
    archive_type: str
    is_encrypted: bool
    password_valid: bool
    entries: list[ArchiveEntry]
    recommended_entry: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["entries"] = [e.to_dict() if hasattr(e, "to_dict") else e for e in self.entries]
        return d


@dataclass
class ExtractedArchiveFile:
    """Metadata for an individual extracted and sanitized file."""

    filename: str
    defanged_name: str
    rel_path: str
    size_bytes: int
    md5: str
    sha256: str
    is_executable: bool
    is_container: bool
    file_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ArchiveExtractionResult:
    """Consolidated findings from archive unpacking and container inspection."""

    archive_type: str
    is_encrypted: bool
    unlocked_with_password: str | None
    files: list[dict[str, Any]]
    total_files: int
    total_size_bytes: int
    threat_tags: list[str]
    mitre_techniques: list[str]
    status: str  # "success", "locked", "corrupt", "unsupported", "bomb_detected"
    error_message: str | None = None
    output_dir: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def detect_archive_type(data: bytes, filename: str = "") -> str:
    """Detect archive or container format from magic bytes and filename extension."""
    ext = ("." + filename.split(".")[-1].lower()) if "." in filename else ""

    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        return "zip"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if data.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if data.startswith(b"\x1f\x8b"):
        return "tar.gz" if "tar" in filename.lower() or ext in (".tgz", ".tar.gz") else "gz"
    if data.startswith(b"MSCF\x00\x00\x00\x00") or ext == ".cab":
        return "cab"
    if data.startswith(b"conectix") or ext == ".vhd":
        return "vhd"

    # ISO 9660 magic at 0x8000, 0x8800, or 0x9000
    for offset in (0x8000, 0x8800, 0x9000):
        if len(data) >= offset + 5 and data[offset : offset + 5] == b"CD001":
            return "iso"

    if ext in (".iso", ".img"):
        return "iso"
    if ext in (".vhd",):
        return "vhd"
    if ext in (".tar",):
        return "tar"
    if ext in (".7z",):
        return "7z"
    if ext in (".rar",):
        return "rar"
    if ext in (".zip",):
        return "zip"

    return "unknown"


def sanitize_rel_path(raw_path: str) -> str:
    """Clean a relative path to prevent directory traversal and drive root bypass."""
    # Strip Windows drive letters (e.g. C:)
    cleaned = re.sub(r"^[A-Za-z]:", "", raw_path)
    # Replace backward slashes
    cleaned = cleaned.replace("\\", "/")
    # Remove null bytes and parent directory tokens
    parts = [p for p in cleaned.split("/") if p and p != ".." and p != "."]
    safe_path = "/".join(parts)
    return safe_path or "unnamed_extracted_file"


def is_safe_path(target_path: str) -> bool:
    """Validate that an archive entry relative path does not escape sandbox (Zip Slip defense).

    Raises:
        ValueError: If Zip Slip path traversal attempt is detected.
    """
    if not target_path:
        return False

    # Reject drive letters like C:
    if re.match(r"^[A-Za-z]:", target_path):
        raise ValueError("Zip Slip vulnerability detected: path traversal attempt")

    # Reject leading slashes (POSIX or Windows)
    if target_path.startswith("/") or target_path.startswith("\\"):
        raise ValueError("Zip Slip vulnerability detected: path traversal attempt")

    normalized = target_path.replace("\\", "/")
    parts = normalized.split("/")

    # Reject parent directory navigation tokens
    if ".." in parts:
        raise ValueError("Zip Slip vulnerability detected: path traversal attempt")

    p = Path(normalized)
    if p.is_absolute() or ".." in p.parts:
        raise ValueError("Zip Slip vulnerability detected: path traversal attempt")

    return True


class ArchiveExtractor:
    """Engine for multi-format archive unpacking, password cracking, and container triage."""

    @classmethod
    def _test_7z_password(cls, archive_path: Path, password: str) -> bool:
        """Test whether 7z can read the archive with the given password."""
        cmd = ["/usr/bin/7z", "t", f"-p{password}", "-y", str(archive_path)]
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=SUBPROCESS_TIMEOUT_SEC)
            return res.returncode == 0
        except Exception:
            return False

    @classmethod
    def _unpack_with_7z(
        cls,
        archive_path: Path,
        dest_dir: Path,
        password: str = "",
    ) -> bool:
        """Extract archive to destination directory using /usr/bin/7z."""
        pwd_arg = f"-p{password}" if password else "-p-"
        cmd = ["/usr/bin/7z", "x", "-y", pwd_arg, f"-o{dest_dir}", str(archive_path)]
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=SUBPROCESS_TIMEOUT_SEC)
            return res.returncode == 0
        except Exception as exc:
            logger.warning("7z extraction failure: %s", exc)
            return False

    @classmethod
    def _extract_zip_pure_python(
        cls,
        archive_path: Path,
        dest_dir: Path,
        passwords: list[str],
    ) -> tuple[bool, str | None, bool]:
        """Attempt extraction using standard zipfile module. Returns (success, password, is_encrypted)."""
        try:
            with zipfile.ZipFile(archive_path) as zf:
                # Check if encrypted
                is_encrypted = any(info.flag_bits & 0x1 for info in zf.infolist())

                working_pwd: str | None = None
                if not is_encrypted:
                    working_pwd = ""
                else:
                    for p in passwords:
                        if not p:
                            continue
                        try:
                            # Test reading first file
                            first_file = next(f for f in zf.infolist() if not f.is_dir())
                            zf.read(first_file, pwd=p.encode())
                            working_pwd = p
                            break
                        except Exception:
                            continue

                if working_pwd is None:
                    return False, None, True

                # Extract files safely
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    safe_name = sanitize_rel_path(info.filename)
                    out_path = dest_dir / safe_name
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    data = zf.read(info, pwd=working_pwd.encode() if working_pwd else None)
                    out_path.write_bytes(data)

                return True, working_pwd, is_encrypted
        except Exception as exc:
            logger.debug("Python zipfile fallback triggered: %s", exc)
            return False, None, False

    @classmethod
    def unpack(
        cls,
        target: bytes | Path | str,
        filename: str = "sample.zip",
        extra_passwords: list[str] | None = None,
        extract_to: Path | str | None = None,
        depth: int = 1,
    ) -> ArchiveExtractionResult:
        """Unpack archive or container with password brute-forcing and zip-bomb limits."""
        if depth > MAX_RECURSION_DEPTH:
            return ArchiveExtractionResult(
                archive_type="recursive_nested",
                is_encrypted=False,
                unlocked_with_password=None,
                files=[],
                total_files=0,
                total_size_bytes=0,
                threat_tags=["Archive.RecursionLimitExceeded"],
                mitre_techniques=[],
                status="bomb_detected",
                error_message="Maximum archive recursion depth (5) exceeded",
            )

        # Prepare raw bytes or path
        temp_dir_obj = None
        if isinstance(target, (str, Path)):
            archive_path = Path(target)
            content = archive_path.read_bytes()
            if filename == "sample.zip":
                filename = archive_path.name
        else:
            content = target
            temp_dir_obj = tempfile.TemporaryDirectory(prefix="malvim_archive_")
            archive_path = Path(temp_dir_obj.name) / filename
            archive_path.write_bytes(content)

        archive_type = detect_archive_type(content, filename=filename)
        if archive_type == "unknown":
            if temp_dir_obj:
                temp_dir_obj.cleanup()
            return ArchiveExtractionResult(
                archive_type="unknown",
                is_encrypted=False,
                unlocked_with_password=None,
                files=[],
                total_files=0,
                total_size_bytes=0,
                threat_tags=[],
                mitre_techniques=[],
                status="unsupported",
                error_message=f"Unsupported archive or container type for {filename}",
            )

        # Destination staging directory
        if extract_to:
            dest_dir = Path(extract_to)
            dest_dir.mkdir(parents=True, exist_ok=True)
        else:
            dest_dir = Path(tempfile.mkdtemp(prefix="malvim_extracted_"))

        # Password candidate list
        passwords = list(COMMON_PASSWORDS)
        if extra_passwords:
            for ep in extra_passwords:
                if ep and ep not in passwords:
                    passwords.insert(1, ep)

        is_encrypted = False
        working_password: str | None = None
        unpacked_successfully = False

        # 1. Try pure-Python zipfile first if standard zip
        if archive_type == "zip":
            success, pwd, enc = cls._extract_zip_pure_python(archive_path, dest_dir, passwords)
            if enc:
                is_encrypted = True
            if success:
                unpacked_successfully = True
                working_password = pwd

        # 2. Try pure-Python tarfile if tar or tar.gz
        if not unpacked_successfully and archive_type in ("tar", "tar.gz", "gz"):
            try:
                mode = "r:gz" if archive_type in ("tar.gz", "gz") else "r:"
                with tarfile.open(archive_path, mode) as tf:
                    for member in tf.getmembers():
                        if not member.isfile():
                            continue
                        safe_name = sanitize_rel_path(member.name)
                        out_path = dest_dir / safe_name
                        out_path.parent.mkdir(parents=True, exist_ok=True)
                        extracted_f = tf.extractfile(member)
                        if extracted_f:
                            out_path.write_bytes(extracted_f.read())
                    unpacked_successfully = True
            except Exception as exc:
                logger.debug("Python tarfile extraction error: %s", exc)

        # 3. Fall back to /usr/bin/7z
        if not unpacked_successfully and os.path.isfile("/usr/bin/7z"):
            # First test empty password
            if cls._test_7z_password(archive_path, ""):
                unpacked_successfully = cls._unpack_with_7z(archive_path, dest_dir, "")
                working_password = ""
            else:
                # Password protected: iterate candidates
                is_encrypted = True
                for candidate in passwords:
                    if not candidate:
                        continue
                    if cls._test_7z_password(archive_path, candidate):
                        working_password = candidate
                        unpacked_successfully = cls._unpack_with_7z(archive_path, dest_dir, candidate)
                        break

        if not unpacked_successfully:
            status = "locked" if is_encrypted else "corrupt"
            if temp_dir_obj:
                temp_dir_obj.cleanup()
            return ArchiveExtractionResult(
                archive_type=archive_type,
                is_encrypted=is_encrypted,
                unlocked_with_password=None,
                files=[],
                total_files=0,
                total_size_bytes=0,
                threat_tags=["Archive.PasswordLocked"] if is_encrypted else ["Archive.ExtractionFailed"],
                mitre_techniques=[],
                status=status,
                error_message="Archive password not in dictionary" if is_encrypted else "Extraction failed or corrupt archive",
                output_dir=str(dest_dir),
            )

        # Enumerate and sanitize extracted files
        extracted_files: list[ExtractedArchiveFile] = []
        total_size = 0
        total_count = 0
        threat_tags: list[str] = []
        mitre_techniques: list[str] = []

        is_container_archive = archive_type in CONTAINER_EXTENSIONS or any(filename.lower().endswith(c) for c in CONTAINER_EXTENSIONS)

        for root, _, filenames in os.walk(dest_dir):
            for fn in filenames:
                fp = Path(root) / fn
                total_count += 1
                if total_count > MAX_FILE_COUNT:
                    return ArchiveExtractionResult(
                        archive_type=archive_type,
                        is_encrypted=is_encrypted,
                        unlocked_with_password=working_password,
                        files=[f.to_dict() for f in extracted_files],
                        total_files=total_count,
                        total_size_bytes=total_size,
                        threat_tags=["Archive.ZipBomb.FileCountExceeded"],
                        mitre_techniques=[],
                        status="bomb_detected",
                        error_message=f"Archive exceeded file limit of {MAX_FILE_COUNT}",
                        output_dir=str(dest_dir),
                    )

                size = fp.stat().st_size
                total_size += size
                if total_size > MAX_EXTRACTED_SIZE:
                    return ArchiveExtractionResult(
                        archive_type=archive_type,
                        is_encrypted=is_encrypted,
                        unlocked_with_password=working_password,
                        files=[f.to_dict() for f in extracted_files],
                        total_files=total_count,
                        total_size_bytes=total_size,
                        threat_tags=["Archive.ZipBomb.SizeExceeded"],
                        mitre_techniques=[],
                        status="bomb_detected",
                        error_message=f"Archive exceeded size limit of {MAX_EXTRACTED_SIZE // (1024*1024)}MB",
                        output_dir=str(dest_dir),
                    )

                # Strip executable bits
                try:
                    fp.chmod(0o644)
                except Exception:
                    pass

                rel_p = str(fp.relative_to(dest_dir))
                file_bytes = fp.read_bytes()
                sha256 = hashlib.sha256(file_bytes).hexdigest()
                md5 = hashlib.md5(file_bytes).hexdigest()

                ext = ("." + fn.split(".")[-1].lower()) if "." in fn else ""
                is_exec = ext in DANGEROUS_EXTENSIONS or file_bytes.startswith(b"MZ") or file_bytes.startswith(b"\x7fELF")
                is_child_container = ext in CONTAINER_EXTENSIONS
                defanged_name = f"{fn}.malware" if is_exec else fn

                if is_exec:
                    threat_tags.append("Archive.ContainsExecutable")
                    if "T1204.002" not in mitre_techniques:
                        mitre_techniques.append("T1204.002")

                if is_container_archive and is_exec:
                    threat_tags.append("Container.MOTWEvasion")
                    if "T1553.005" not in mitre_techniques:
                        mitre_techniques.append("T1553.005")

                extracted_files.append(
                    ExtractedArchiveFile(
                        filename=fn,
                        defanged_name=defanged_name,
                        rel_path=rel_p,
                        size_bytes=size,
                        md5=md5,
                        sha256=sha256,
                        is_executable=is_exec,
                        is_container=is_child_container,
                        file_path=str(fp),
                    )
                )

        if is_encrypted:
            threat_tags.append("Archive.PasswordProtected")

        if temp_dir_obj:
            temp_dir_obj.cleanup()

        return ArchiveExtractionResult(
            archive_type=archive_type,
            is_encrypted=is_encrypted,
            unlocked_with_password=working_password,
            files=[f.to_dict() for f in extracted_files],
            total_files=len(extracted_files),
            total_size_bytes=total_size,
            threat_tags=sorted(list(set(threat_tags))),
            mitre_techniques=sorted(list(set(mitre_techniques))),
            status="success",
            error_message=None,
            output_dir=str(dest_dir),
        )


def _pick_recommended_entry(entries: list[ArchiveEntry]) -> str | None:
    """Select the primary payload entry (e.g. main executable binary)."""
    non_dirs = [e for e in entries if not e.is_directory]
    if not non_dirs:
        return None

    def priority(entry: ArchiveEntry) -> tuple[int, int, int]:
        ext = ("." + entry.filename.split(".")[-1].lower()) if "." in entry.filename else ""
        if ext == ".exe":
            type_weight = 100
        elif ext in (".elf", ".bin"):
            type_weight = 90
        elif ext in (".bat", ".cmd", ".ps1", ".sh"):
            type_weight = 80
        elif ext in (".dll", ".scr", ".msi", ".vbs", ".js", ".hta"):
            type_weight = 70
        elif ext in EXECUTABLE_EXTENSIONS:
            type_weight = 60
        else:
            type_weight = 10
        # Prefer shallower files (fewer path separators)
        depth = entry.filename.replace("\\", "/").count("/")
        return (type_weight, -depth, entry.size_bytes)

    sorted_candidates = sorted(non_dirs, key=priority, reverse=True)
    return sorted_candidates[0].filename


def _test_password_with_7z(data: bytes, filename: str, password: str) -> bool:
    """Test archive password using 7z command line utility."""
    if not os.path.isfile("/usr/bin/7z"):
        return False
    with tempfile.TemporaryDirectory(prefix="malvim_test_7z_") as td:
        arch_p = Path(td) / filename
        arch_p.write_bytes(data)
        pwd_arg = f"-p{password}" if password else "-p-"
        res = subprocess.run(
            ["/usr/bin/7z", "t", pwd_arg, "-y", str(arch_p)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=SUBPROCESS_TIMEOUT_SEC,
        )
        return res.returncode == 0


def _inspect_with_7z(
    data: bytes,
    filename: str,
    archive_type: str,
    password: str | None,
) -> ArchiveInspectionResult:
    """Inspect complex archive or non-standard zip using /usr/bin/7z."""
    if not os.path.isfile("/usr/bin/7z"):
        return ArchiveInspectionResult(
            is_archive=True,
            archive_type=archive_type,
            is_encrypted=False,
            password_valid=False,
            entries=[],
            error="7z utility not found on host system",
        )

    with tempfile.TemporaryDirectory(prefix="malvim_insp_7z_") as td:
        arch_p = Path(td) / filename
        arch_p.write_bytes(data)

        # 1. Test empty password to check if archive is encrypted
        empty_test = subprocess.run(
            ["/usr/bin/7z", "t", "-p-", "-y", str(arch_p)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=SUBPROCESS_TIMEOUT_SEC,
        )
        is_encrypted = (empty_test.returncode != 0)

        # 2. Test provided password if encrypted
        password_valid = True
        if is_encrypted:
            if password:
                pwd_test = subprocess.run(
                    ["/usr/bin/7z", "t", f"-p{password}", "-y", str(arch_p)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=SUBPROCESS_TIMEOUT_SEC,
                )
                password_valid = (pwd_test.returncode == 0)
            else:
                password_valid = False

        # 3. List entries via 7z l -slt
        list_cmd = ["/usr/bin/7z", "l", "-slt"]
        if password_valid and password:
            list_cmd.append(f"-p{password}")
        else:
            list_cmd.append("-p-")
        list_cmd.append(str(arch_p))

        l_res = subprocess.run(
            list_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=SUBPROCESS_TIMEOUT_SEC,
        )

        entries: list[ArchiveEntry] = []
        total_uncompressed = 0
        error_msg = None if password_valid else "Invalid archive password"

        current_entry: dict[str, str] = {}
        for line in l_res.stdout.splitlines():
            line = line.strip()
            if not line:
                if "Path" in current_entry and current_entry["Path"] != str(arch_p):
                    p_name = current_entry["Path"]
                    is_safe_path(p_name)
                    size = int(current_entry.get("Size", 0) or 0)
                    packed = int(current_entry.get("Packed Size", 0) or 0)
                    is_dir = "D" in current_entry.get("Attributes", "") or current_entry.get("Folder", "") == "+"
                    if current_entry.get("Encrypted", "") == "+":
                        is_encrypted = True

                    total_uncompressed += size
                    if total_uncompressed > MAX_EXTRACT_SIZE_BYTES:
                        raise ValueError(f"Decompression bomb detected: size exceeds limit ({MAX_EXTRACT_SIZE_BYTES // (1024*1024)}MB)")
                    if len(entries) >= MAX_FILE_COUNT:
                        raise ValueError(f"Decompression bomb detected: file count exceeds limit ({MAX_FILE_COUNT})")

                    ext = ("." + p_name.split(".")[-1].lower()) if "." in p_name else ""
                    is_exec = ext in EXECUTABLE_EXTENSIONS and not is_dir
                    entries.append(
                        ArchiveEntry(
                            filename=p_name,
                            size_bytes=size,
                            compressed_bytes=packed,
                            is_executable=is_exec,
                            is_recommended=False,
                            is_directory=is_dir,
                        )
                    )
                current_entry = {}
            elif "=" in line:
                k, _, v = line.partition("=")
                current_entry[k.strip()] = v.strip()

        if "Path" in current_entry and current_entry["Path"] != str(arch_p):
            p_name = current_entry["Path"]
            is_safe_path(p_name)
            size = int(current_entry.get("Size", 0) or 0)
            packed = int(current_entry.get("Packed Size", 0) or 0)
            is_dir = "D" in current_entry.get("Attributes", "") or current_entry.get("Folder", "") == "+"
            if current_entry.get("Encrypted", "") == "+":
                is_encrypted = True

            total_uncompressed += size
            if total_uncompressed > MAX_EXTRACT_SIZE_BYTES:
                raise ValueError(f"Decompression bomb detected: size exceeds limit ({MAX_EXTRACT_SIZE_BYTES // (1024*1024)}MB)")
            if len(entries) >= MAX_FILE_COUNT:
                raise ValueError(f"Decompression bomb detected: file count exceeds limit ({MAX_FILE_COUNT})")

            ext = ("." + p_name.split(".")[-1].lower()) if "." in p_name else ""
            is_exec = ext in EXECUTABLE_EXTENSIONS and not is_dir
            entries.append(
                ArchiveEntry(
                    filename=p_name,
                    size_bytes=size,
                    compressed_bytes=packed,
                    is_executable=is_exec,
                    is_recommended=False,
                    is_directory=is_dir,
                )
            )

        recommended = _pick_recommended_entry(entries)
        if recommended:
            for e in entries:
                if e.filename == recommended:
                    e.is_recommended = True

        return ArchiveInspectionResult(
            is_archive=True,
            archive_type=archive_type,
            is_encrypted=is_encrypted,
            password_valid=password_valid,
            entries=entries,
            recommended_entry=recommended,
            error=error_msg,
        )


def inspect_archive(
    data: bytes,
    filename: str = "sample.zip",
    password: str | None = "infected",
) -> ArchiveInspectionResult:
    """Inspect archive contents, check encryption status, validate password, and recommend primary payload."""
    archive_type = detect_archive_type(data, filename=filename)
    if archive_type == "unknown":
        return ArchiveInspectionResult(
            is_archive=False,
            archive_type="unknown",
            is_encrypted=False,
            password_valid=False,
            entries=[],
            recommended_entry=None,
            error=f"Unsupported or unrecognized archive format for {filename}",
        )

    entries: list[ArchiveEntry] = []
    is_encrypted = False
    password_valid = True
    error_msg: str | None = None
    total_uncompressed = 0

    if archive_type == "zip":
        try:
            import io
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infolist = zf.infolist()
                if len(infolist) > MAX_FILE_COUNT:
                    raise ValueError(f"Decompression bomb detected: file count ({len(infolist)}) exceeds limit ({MAX_FILE_COUNT})")

                # Check for Zip Slip and size limit across all entries
                for info in infolist:
                    is_safe_path(info.filename)
                    total_uncompressed += info.file_size
                    if total_uncompressed > MAX_EXTRACT_SIZE_BYTES:
                        raise ValueError(f"Decompression bomb detected: total uncompressed size exceeds limit ({MAX_EXTRACT_SIZE_BYTES // (1024*1024)}MB)")

                is_encrypted = any(bool(info.flag_bits & 0x1) for info in infolist)

                if is_encrypted:
                    test_target = next((f for f in infolist if not f.is_dir()), None)
                    if test_target:
                        test_pwd = (password or "").encode("utf-8")
                        try:
                            zf.open(test_target, pwd=test_pwd).read(128)
                            password_valid = True
                        except RuntimeError:
                            password_valid = False
                            error_msg = "Invalid archive password"
                        except NotImplementedError:
                            # Standard zipfile does not support WinZip AES-256; test with 7z
                            password_valid = _test_password_with_7z(data, filename, password or "")
                            if not password_valid:
                                error_msg = "Invalid archive password"
                        except Exception as exc:
                            password_valid = False
                            error_msg = f"Archive decryption error: {exc}"
                    else:
                        password_valid = True

                for info in infolist:
                    ext = ("." + info.filename.split(".")[-1].lower()) if "." in info.filename else ""
                    is_exec = ext in EXECUTABLE_EXTENSIONS and not info.is_dir()
                    entries.append(
                        ArchiveEntry(
                            filename=info.filename,
                            size_bytes=info.file_size,
                            compressed_bytes=info.compress_size,
                            is_executable=is_exec,
                            is_recommended=False,
                            is_directory=info.is_dir(),
                        )
                    )
        except zipfile.BadZipFile:
            return _inspect_with_7z(data, filename, archive_type, password)

    elif archive_type in ("tar", "tar.gz", "tar.bz2", "gz", "tgz", "tbz2"):
        import io
        mode = "r:*"
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode=mode) as tf:
                members = tf.getmembers()
                if len(members) > MAX_FILE_COUNT:
                    raise ValueError(f"Decompression bomb detected: file count ({len(members)}) exceeds limit ({MAX_FILE_COUNT})")

                for m in members:
                    is_safe_path(m.name)
                    total_uncompressed += m.size
                    if total_uncompressed > MAX_EXTRACT_SIZE_BYTES:
                        raise ValueError(f"Decompression bomb detected: total uncompressed size exceeds limit ({MAX_EXTRACT_SIZE_BYTES // (1024*1024)}MB)")

                    ext = ("." + m.name.split(".")[-1].lower()) if "." in m.name else ""
                    is_exec = ext in EXECUTABLE_EXTENSIONS and m.isfile()
                    entries.append(
                        ArchiveEntry(
                            filename=m.name,
                            size_bytes=m.size,
                            compressed_bytes=0,
                            is_executable=is_exec,
                            is_recommended=False,
                            is_directory=m.isdir(),
                        )
                    )
        except Exception:
            return _inspect_with_7z(data, filename, archive_type, password)

    else:
        return _inspect_with_7z(data, filename, archive_type, password)

    recommended = _pick_recommended_entry(entries)
    if recommended:
        for e in entries:
            if e.filename == recommended:
                e.is_recommended = True

    return ArchiveInspectionResult(
        is_archive=True,
        archive_type=archive_type,
        is_encrypted=is_encrypted,
        password_valid=password_valid,
        entries=entries,
        recommended_entry=recommended,
        error=error_msg,
    )


def extract_archive_entry(
    data: bytes,
    filename: str,
    entry_name: str,
    password: str | None = "infected",
) -> tuple[str, bytes]:
    """Extract a single entry from an archive, returning (filename, bytes).

    Enforces Zip Slip defenses, decompression bomb limits, and password decryption.
    """
    is_safe_path(entry_name)
    archive_type = detect_archive_type(data, filename=filename)
    if archive_type == "unknown":
        raise ValueError(f"Unsupported archive format for {filename}")

    # 1. Pure-Python zipfile
    if archive_type == "zip":
        import io
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                target_info = None
                for info in zf.infolist():
                    if info.filename == entry_name or info.filename.rstrip("/") == entry_name.rstrip("/"):
                        target_info = info
                        break

                if target_info is None:
                    raise FileNotFoundError(f"Entry '{entry_name}' not found in archive")

                if target_info.file_size > MAX_EXTRACT_SIZE_BYTES:
                    raise ValueError(f"Decompression bomb detected: entry size ({target_info.file_size}) exceeds limit")

                pwd_bytes = (password or "").encode("utf-8") if (target_info.flag_bits & 0x1) else None
                try:
                    extracted_bytes = zf.read(target_info, pwd=pwd_bytes)
                    base_name = os.path.basename(target_info.filename.replace("\\", "/")) or target_info.filename
                    return base_name, extracted_bytes
                except RuntimeError as exc:
                    raise ValueError("Invalid archive password") from exc
                except NotImplementedError:
                    pass  # AES-256 fallback to 7z below
        except zipfile.BadZipFile:
            pass

    # 2. Pure-Python tarfile
    if archive_type in ("tar", "tar.gz", "tar.bz2", "gz", "tgz", "tbz2"):
        import io
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                target_member = None
                for m in tf.getmembers():
                    if m.name == entry_name or m.name.rstrip("/") == entry_name.rstrip("/"):
                        target_member = m
                        break

                if target_member is None:
                    raise FileNotFoundError(f"Entry '{entry_name}' not found in archive")

                if target_member.size > MAX_EXTRACT_SIZE_BYTES:
                    raise ValueError(f"Decompression bomb detected: entry size ({target_member.size}) exceeds limit")

                extracted_f = tf.extractfile(target_member)
                if extracted_f is None:
                    raise ValueError(f"Cannot extract directory entry '{entry_name}'")
                extracted_bytes = extracted_f.read()
                base_name = os.path.basename(target_member.name.replace("\\", "/")) or target_member.name
                return base_name, extracted_bytes
        except Exception as exc:
            if isinstance(exc, (ValueError, FileNotFoundError)):
                raise

    # 3. 7z fallback (for 7z, rar, or AES encrypted zip)
    if not os.path.isfile("/usr/bin/7z"):
        raise RuntimeError("7z utility not found on host system")

    with tempfile.TemporaryDirectory(prefix="malvim_ext_entry_") as td:
        arch_p = Path(td) / filename
        arch_p.write_bytes(data)
        out_dir = Path(td) / "out"
        out_dir.mkdir(parents=True, exist_ok=True)

        pwd_arg = f"-p{password}" if password else "-p-"
        cmd = ["/usr/bin/7z", "x", "-y", pwd_arg, f"-o{out_dir}", str(arch_p), entry_name]
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=SUBPROCESS_TIMEOUT_SEC,
        )

        if res.returncode != 0:
            stderr_out = res.stderr.decode("utf-8", errors="replace")
            if "Wrong password" in stderr_out or "Cannot open encrypted archive" in stderr_out or res.returncode == 2:
                raise ValueError("Invalid archive password")
            raise RuntimeError(f"Failed to extract entry '{entry_name}' using 7z: {stderr_out}")

        norm_entry = entry_name.replace("\\", "/")
        target_path = out_dir / norm_entry
        if not target_path.exists():
            base_name = os.path.basename(norm_entry)
            found = list(out_dir.rglob(base_name))
            if found:
                target_path = found[0]
            else:
                raise FileNotFoundError(f"Entry '{entry_name}' not found after extraction")

        if target_path.stat().st_size > MAX_EXTRACT_SIZE_BYTES:
            raise ValueError("Decompression bomb detected: entry size exceeds limit")

        extracted_bytes = target_path.read_bytes()
        base_name = target_path.name
        return base_name, extracted_bytes
