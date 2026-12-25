"""Cryptographically Verifiable Signed Case Bundle Engine (.openware).

Provides portable, gzipped tar archive packaging with SHA-256 file manifest digests
and HMAC integrity signatures for complete round-trip forensic preservation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..core.config import settings
from ..db.vault import ThreatVault
from ..telemetry.duckdb_engine import export_session_to_parquet
from ..telemetry.models import GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.reporting.case_bundle")

BUNDLE_VERSION = "1.0"
SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
MAX_BUNDLE_UPLOAD_BYTES = 128 * 1024 * 1024
MAX_BUNDLE_MEMBER_BYTES = 128 * 1024 * 1024
MAX_BUNDLE_UNCOMPRESSED_BYTES = 256 * 1024 * 1024


def validate_safe_session_id(session_id: Any, *, field_name: str = "session_id") -> str:
    """Validate that a session identifier contains no path separators, traversal segments, or unsafe characters."""
    if not isinstance(session_id, str) or not SAFE_SESSION_ID_RE.fullmatch(session_id):
        raise ValueError(f"Unsafe or invalid {field_name}: {session_id!r}")
    return session_id


def resolve_contained_path(base_dir: Path, *parts: str) -> Path:
    """Resolve a child path strictly inside base_dir, rejecting any traversal escape."""
    base_resolved = Path(base_dir).resolve()
    target_resolved = base_resolved.joinpath(*parts).resolve()
    if target_resolved == base_resolved or not target_resolved.is_relative_to(base_resolved):
        raise ValueError(f"Path traversal detected outside {base_resolved}: {parts!r}")
    return target_resolved


def _validate_tar_member_name(name: str) -> str:
    """Validate and normalize a tar member relative POSIX path, rejecting traversal or special names."""
    if not isinstance(name, str) or not name or "\x00" in name or "\\" in name:
        raise ValueError(f"Path traversal detected in archive entry: {name!r}")
    if name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
        raise ValueError(f"Path traversal detected in archive entry: {name!r}")
    parts = name.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"Path traversal detected in archive entry: {name!r}")
    return "/".join(parts)


def _check_tar_member_safe(member: tarfile.TarInfo) -> tuple[bool, str]:
    """Ensure a tar member is strictly a regular file (never symlink, hardlink, FIFO, device, or dir)."""
    if member.issym() or member.islnk():
        return False, f"Unsafe symlink or hardlink detected in archive entry: {member.name}"
    if not member.isfile():
        return False, f"Non-regular file member rejected in archive entry: {member.name}"
    return True, ""


def _read_bounded_member_bytes(
    tar: tarfile.TarFile,
    member: tarfile.TarInfo,
    remaining_budget: int,
    max_member_bytes: int | None = None,
) -> bytes:
    """Read a regular tar member cleanly while enforcing per-member and total uncompressed byte budgets."""
    member_limit = MAX_BUNDLE_MEMBER_BYTES if max_member_bytes is None else max_member_bytes
    effective_limit = min(member_limit, remaining_budget)
    if member.size < 0 or member.size > effective_limit:
        raise ValueError(
            f"Archive entry {member.name} exceeds allowed uncompressed size limit "
            f"({member.size} > {effective_limit} bytes)"
        )

    extracted_f = tar.extractfile(member)
    if not extracted_f:
        raise ValueError(f"Failed to read archive entry: {member.name}")

    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = extracted_f.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > effective_limit:
            raise ValueError(
                f"Archive entry {member.name} exceeded uncompressed size limit ({effective_limit} bytes)"
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _compute_sha256(path: Path) -> str:
    """Computes standard hexadecimal SHA-256 digest of a local file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _compute_bytes_sha256(data: bytes) -> str:
    """Computes SHA-256 digest of an in-memory byte buffer."""
    return hashlib.sha256(data).hexdigest()


def _compute_manifest_signature(files_map: dict[str, Any], secret_key: str) -> str:
    """Generates an HMAC-SHA256 digest over the canonically sorted JSON files map."""
    canonical = json.dumps(files_map, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def build_case_bundle(
    session_dir: Path,
    session_id: str,
    output_path: Path | None = None,
    secret_key: str | None = None,
) -> Path:
    """Builds a signed .openware case bundle from an analysis session directory."""
    session_dir = Path(session_dir)
    if not session_dir.exists():
        raise FileNotFoundError(f"Session directory not found: {session_dir}")

    sk = secret_key or settings.BUNDLE_SIGNING_KEY
    if output_path is None:
        output_path = session_dir / f"{session_id}.openware"
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # 1. Ensure Parquet columnar files exist if report.json is available
    events_pq = session_dir / "events.parquet"
    network_pq = session_dir / "network.parquet"
    report_file = session_dir / "report.json"

    if (not events_pq.exists() or not network_pq.exists()) and report_file.exists():
        try:
            report_data = json.loads(report_file.read_text(encoding="utf-8"))
            raw_events = report_data.get("timeline", [])
            raw_sinks = report_data.get("network_sinks", [])
            ev_models = [GuestEvent.from_dict(e, default_session_id=session_id) for e in raw_events]
            sink_models = [NetworkSinkEntry.from_dict(s) for s in raw_sinks]
            export_session_to_parquet(session_dir, ev_models, sink_models)
        except Exception as exc:
            logger.warning("Could not auto-generate parquet files during bundle build: %s", exc)

    # 2. Discover files to include
    files_to_pack: list[tuple[Path, str]] = []  # (absolute_path, relative_name_in_tar)

    candidate_root_files = [
        "report.json",
        "report.html",
        "events.parquet",
        "network.parquet",
        "capture.pcap",
        "notes.json",
        "sslkeylog.txt",
        "synthesized_rules.json",
    ]
    for filename in candidate_root_files:
        fp = session_dir / filename
        if fp.exists() and fp.is_file():
            files_to_pack.append((fp, filename))

    # Screenshots / keyframes
    keyframes_dir = session_dir / "keyframes"
    if keyframes_dir.exists() and keyframes_dir.is_dir():
        for kf in sorted(keyframes_dir.glob("*.png")):
            if kf.is_file():
                files_to_pack.append((kf, f"keyframes/{kf.name}"))

    # Carved process memory dumps
    for d_name in ("dumps", "memory_dumps"):
        d_dir = session_dir / d_name
        if d_dir.exists() and d_dir.is_dir():
            for item in sorted(d_dir.iterdir()):
                if item.is_file():
                    files_to_pack.append((item, f"dumps/{item.name}"))

    # Carved secondary payloads & dropped files
    artifacts_dir = session_dir / "artifacts"
    if artifacts_dir.exists() and artifacts_dir.is_dir():
        for item in sorted(artifacts_dir.iterdir()):
            if item.is_file():
                files_to_pack.append((item, f"artifacts/{item.name}"))

    # Synthesized detection rules
    rules_dir = session_dir / "rules"
    if rules_dir.exists() and rules_dir.is_dir():
        for item in sorted(rules_dir.rglob("*")):
            if item.is_file():
                rel_path = item.relative_to(rules_dir).as_posix()
                files_to_pack.append((item, f"rules/{rel_path}"))

    # 3. Build manifest metadata and calculate SHA256 for all files
    target_sample = {
        "name": "sample.bin",
        "sha256": "",
        "size_bytes": 0,
    }
    if report_file.exists():
        try:
            r_data = json.loads(report_file.read_text(encoding="utf-8"))
            s_data = r_data.get("sample", {})
            target_sample["name"] = s_data.get("name", "sample.bin")
            target_sample["sha256"] = s_data.get("hashes", {}).get("sha256", "")
            target_sample["size_bytes"] = s_data.get("size_bytes", 0)
        except Exception:
            pass

    files_map: dict[str, dict[str, Any]] = {}
    for abs_path, rel_name in files_to_pack:
        files_map[rel_name] = {
            "sha256": _compute_sha256(abs_path),
            "size_bytes": abs_path.stat().st_size,
        }

    signature = _compute_manifest_signature(files_map, sk)

    manifest = {
        "openware_version": BUNDLE_VERSION,
        "bundle_id": f"bundle_{session_id}_{int(time.time())}",
        "session_id": session_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "created_by": "OpenWare KVM Malware Analysis Sandbox",
        "target_sample": target_sample,
        "files": files_map,
        "signature": signature,
    }

    # 4. Pack into tar.gz
    with tempfile.TemporaryDirectory() as tmpdir:
        manifest_path = Path(tmpdir) / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        with tarfile.open(output_path, "w:gz") as tar:
            # Add manifest.json first
            tar.add(manifest_path, arcname="manifest.json")
            # Add all payload files
            for abs_path, rel_name in files_to_pack:
                tar.add(abs_path, arcname=rel_name)

    logger.info("Built verifiable case bundle %s (%d files)", output_path, len(files_to_pack))
    return output_path


def verify_case_bundle(
    bundle_path: Path,
    secret_key: str | None = None,
) -> tuple[bool, dict[str, Any], list[str]]:
    """Verifies internal SHA-256 digests, member safety, size limits, and HMAC signature of a .openware bundle.

    Returns:
        (is_valid: bool, manifest: dict, errors: list[str])
    """
    bundle_path = Path(bundle_path)
    if not bundle_path.exists():
        return False, {}, [f"Bundle archive not found: {bundle_path}"]

    errors: list[str] = []
    manifest: dict[str, Any] = {}
    remaining_budget = MAX_BUNDLE_UNCOMPRESSED_BYTES

    try:
        with tarfile.open(bundle_path, "r:gz") as tar:
            all_members = tar.getmembers()
            tar_members: dict[str, tarfile.TarInfo] = {}
            manifest_member: tarfile.TarInfo | None = None

            # 0. Pre-scan all members for symlinks/hardlinks/non-regular entries, duplicates, and traversal
            for member in all_members:
                is_safe_type, type_err = _check_tar_member_safe(member)
                if not is_safe_type:
                    errors.append(type_err)
                    continue

                try:
                    clean_name = _validate_tar_member_name(member.name)
                except ValueError as path_err:
                    errors.append(str(path_err))
                    continue

                if clean_name == "manifest.json":
                    if manifest_member is not None:
                        errors.append("Duplicate manifest.json entry in archive")
                    else:
                        manifest_member = member
                    continue

                if clean_name in tar_members:
                    errors.append(f"Duplicate archive entry rejected: {clean_name}")
                    continue
                tar_members[clean_name] = member

            if manifest_member is None:
                if errors:
                    return False, {}, errors
                return False, {}, ["manifest.json is missing from case bundle"]

            # 1. Read and parse manifest.json with bounded budget
            try:
                manifest_bytes = _read_bounded_member_bytes(tar, manifest_member, remaining_budget)
                remaining_budget -= len(manifest_bytes)
                manifest = json.loads(manifest_bytes.decode("utf-8"))
                if not isinstance(manifest, dict):
                    return False, {}, ["Corrupted manifest.json: root must be a JSON object"]
            except Exception as exc:
                return False, {}, [f"Corrupted manifest.json: {exc}"]

            # Validate manifest session_id strictly
            try:
                validate_safe_session_id(manifest.get("session_id"), field_name="manifest.session_id")
            except ValueError as sid_err:
                errors.append(str(sid_err))

            # 2. Verify signature
            files_map = manifest.get("files", {})
            if not isinstance(files_map, dict):
                return False, manifest, errors + ["Invalid manifest.json: 'files' must be an object"]

            recorded_sig = manifest.get("signature", "")
            sk = secret_key or settings.BUNDLE_SIGNING_KEY
            expected_sig = _compute_manifest_signature(files_map, sk)

            if recorded_sig != expected_sig:
                errors.append(f"HMAC Signature mismatch: expected {expected_sig[:8]}..., got {recorded_sig[:8]}...")

            # 3. Check every file listed in manifest matches archive contents & stays within budget
            for rel_name, meta in files_map.items():
                try:
                    clean_rel = _validate_tar_member_name(rel_name)
                except ValueError as rel_err:
                    errors.append(str(rel_err))
                    continue

                if clean_rel not in tar_members:
                    errors.append(f"Missing file in archive: {rel_name}")
                    continue

                member = tar_members[clean_rel]
                try:
                    content = _read_bounded_member_bytes(tar, member, remaining_budget)
                    remaining_budget -= len(content)
                except ValueError as size_err:
                    errors.append(str(size_err))
                    continue

                actual_sha = _compute_bytes_sha256(content)
                expected_sha = meta.get("sha256", "") if isinstance(meta, dict) else ""

                if actual_sha != expected_sha:
                    errors.append(f"SHA-256 digest mismatch for {rel_name}: expected {expected_sha}, got {actual_sha}")

            # 4. Check for undeclared files in tar
            for m_name in tar_members:
                if m_name not in files_map:
                    errors.append(f"Undeclared file present in bundle: {m_name}")

    except Exception as exc:
        return False, {}, [f"Failed to open archive {bundle_path}: {exc}"]

    is_valid = len(errors) == 0
    return is_valid, manifest, errors


def import_case_bundle(
    bundle_path: Path,
    sessions_dir: Path,
    secret_key: str | None = None,
    vault_db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Unpacks, verifies, and indexes a .openware bundle into local sessions and Threat Vault."""
    bundle_path = Path(bundle_path)
    is_valid, manifest, errors = verify_case_bundle(bundle_path, secret_key)
    if not is_valid:
        raise ValueError(f"Case bundle validation failed: {'; '.join(errors)}")

    session_id = validate_safe_session_id(manifest.get("session_id"), field_name="manifest.session_id")
    dest_dir = resolve_contained_path(Path(sessions_dir), session_id)
    dest_dir.mkdir(parents=True, exist_ok=True)

    files_map = manifest.get("files", {})
    allowed_names = {"manifest.json"} | (set(files_map.keys()) if isinstance(files_map, dict) else set())
    remaining_budget = MAX_BUNDLE_UNCOMPRESSED_BYTES
    seen_names: set[str] = set()
    extracted_files: list[str] = []

    with tarfile.open(bundle_path, "r:gz") as tar:
        for member in tar.getmembers():
            is_safe_type, type_err = _check_tar_member_safe(member)
            if not is_safe_type:
                raise ValueError(type_err)

            clean_name = _validate_tar_member_name(member.name)
            if clean_name in seen_names:
                raise ValueError(f"Duplicate archive entry rejected: {clean_name}")
            seen_names.add(clean_name)

            if clean_name not in allowed_names:
                raise ValueError(f"Undeclared file present in bundle: {clean_name}")

            target_path = resolve_contained_path(dest_dir, clean_name)
            data = _read_bounded_member_bytes(tar, member, remaining_budget)
            remaining_budget -= len(data)

            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_bytes(data)
            extracted_files.append(clean_name)

    # Re-index into Threat Vault if report.json was extracted
    report_file = dest_dir / "report.json"
    notes_file = dest_dir / "notes.json"
    vault_entry = None
    if report_file.exists():
        try:
            report_data = json.loads(report_file.read_text(encoding="utf-8"))
            if isinstance(report_data, dict):
                if notes_file.exists() and notes_file.is_file():
                    try:
                        raw_notes = json.loads(notes_file.read_text(encoding="utf-8"))
                        if isinstance(raw_notes, list):
                            report_data["notes"] = raw_notes
                        elif isinstance(raw_notes, dict) and isinstance(raw_notes.get("notes"), list):
                            report_data["notes"] = raw_notes["notes"]
                    except Exception as note_exc:
                        logger.warning("Could not parse notes.json during bundle import: %s", note_exc)

                if not isinstance(report_data.get("events"), list):
                    report_data["events"] = list(report_data.get("timeline") or [])

                html_file = dest_dir / "report.html"
                vault = ThreatVault.get_instance(db_path=vault_db_path)
                vault_entry = vault.archive_report_data(
                    report_data,
                    html_path=str(html_file) if html_file.exists() else "",
                    json_path=str(report_file),
                )
        except Exception as exc:
            logger.warning("Failed to auto-index imported bundle into Threat Vault: %s", exc)

    return {
        "success": True,
        "session_id": session_id,
        "bundle_id": manifest.get("bundle_id"),
        "files_extracted": extracted_files,
        "manifest": manifest,
        "vault_indexed": vault_entry is not None,
    }


def verify_bundle_roundtrip(session_dir: Path, session_id: str, secret_key: str | None = None) -> bool:
    """Verifies that bundling, wiping/staging, and importing a session produces 100% SHA-256 parity."""
    with tempfile.TemporaryDirectory() as tmpdir:
        bundle_out = Path(tmpdir) / f"{session_id}.openware"
        build_case_bundle(session_dir, session_id, output_path=bundle_out, secret_key=secret_key)

        is_valid, manifest, errors = verify_case_bundle(bundle_out, secret_key=secret_key)
        if not is_valid:
            logger.error("Roundtrip verification failed: bundle is invalid: %s", errors)
            return False

        import_dir = Path(tmpdir) / "imported_sessions"
        res = import_case_bundle(bundle_out, import_dir, secret_key=secret_key)
        if not res.get("success"):
            return False

        extracted_dir = import_dir / session_id
        for rel_name, meta in manifest.get("files", {}).items():
            extracted_file = extracted_dir / rel_name
            if not extracted_file.exists():
                logger.error("Roundtrip error: missing extracted file %s", rel_name)
                return False
            actual_sha = _compute_sha256(extracted_file)
            if actual_sha != meta["sha256"]:
                logger.error("Roundtrip error: hash mismatch on %s: %s vs %s", rel_name, actual_sha, meta["sha256"])
                return False

    return True
