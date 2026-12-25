"""MalVim Persistent Threat Vault Database.

Provides persistent SQLite-backed storage and fast indexing for historical
detonation sessions, IOC bundles, MITRE ATT&CK techniques, and forensic artifacts.
Zero external database dependencies; uses Python standard library sqlite3 in WAL mode.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import time
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator

from ..core.config import settings

logger = logging.getLogger("malvim.db.vault")


@dataclass
class VaultEntry:
    """Historical detonation record indexed within the Threat Vault."""

    session_id: str
    created_at: float
    created_at_iso: str
    sample_name: str
    sample_sha256: str
    sample_md5: str = ""
    sample_size: int = 0
    os_profile: str = "linux_alpine"
    verdict_score: int = 0
    verdict_severity: str = "clean"
    verdict_confidence: float = 1.0
    detected_rat: str = ""
    detected_signatures: list[str] = field(default_factory=list)
    mitre_techniques: list[dict[str, Any]] = field(default_factory=list)
    ioc_summary: dict[str, Any] = field(default_factory=dict)
    report_html_path: str = ""
    report_json_path: str = ""
    events_count: int = 0
    network_sinks_count: int = 0
    keyframes_count: int = 0
    full_bundle: dict[str, Any] = field(default_factory=dict)

    def to_dict(self, include_bundle: bool = False) -> dict[str, Any]:
        """Convert entry into serializable dictionary."""
        d = {
            "session_id": self.session_id,
            "created_at": self.created_at,
            "created_at_iso": self.created_at_iso,
            "sample_name": self.sample_name,
            "sample_sha256": self.sample_sha256,
            "sample_md5": self.sample_md5,
            "sample_size": self.sample_size,
            "os_profile": self.os_profile,
            "verdict_score": self.verdict_score,
            "verdict_severity": self.verdict_severity,
            "verdict_confidence": round(self.verdict_confidence, 2),
            "detected_rat": self.detected_rat,
            "detected_signatures": self.detected_signatures,
            "mitre_techniques": self.mitre_techniques,
            "ioc_summary": self.ioc_summary,
            "report_html_path": self.report_html_path,
            "report_json_path": self.report_json_path,
            "events_count": self.events_count,
            "network_sinks_count": self.network_sinks_count,
            "keyframes_count": self.keyframes_count,
        }
        if include_bundle:
            d["full_bundle"] = self.full_bundle
        return d


class ThreatVault:
    """Thread-safe SQLite persistent manager for MalVim detonation history."""

    _instance: ThreatVault | None = None

    def __init__(self, db_path: Path | str | None = None) -> None:
        if db_path is None:
            env_db = os.environ.get("MALVIM_VAULT_DB_PATH")
            self.db_path = Path(env_db) if env_db else settings.VAULT_DB_PATH
        else:
            self.db_path = Path(db_path)

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @classmethod
    def get_instance(cls, db_path: Path | str | None = None) -> ThreatVault:
        """Singleton accessor for the Threat Vault engine."""
        if cls._instance is None:
            cls._instance = cls(db_path=db_path)
        elif db_path is not None and cls._instance.db_path != Path(db_path):
            cls._instance = cls(db_path=db_path)
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        """Reset singleton instance (useful for testing)."""
        cls._instance = None

    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        """Provide a managed SQLite connection configured for concurrent WAL access."""
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        """Create database tables and performance indexes if not present."""
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    created_at REAL NOT NULL,
                    created_at_iso TEXT NOT NULL,
                    sample_name TEXT NOT NULL,
                    sample_sha256 TEXT NOT NULL,
                    sample_md5 TEXT DEFAULT '',
                    sample_size INTEGER DEFAULT 0,
                    os_profile TEXT NOT NULL,
                    verdict_score INTEGER NOT NULL,
                    verdict_severity TEXT NOT NULL,
                    verdict_confidence REAL DEFAULT 1.0,
                    detected_rat TEXT DEFAULT '',
                    detected_signatures TEXT DEFAULT '[]',
                    mitre_techniques TEXT DEFAULT '[]',
                    ioc_summary TEXT DEFAULT '{}',
                    report_html_path TEXT DEFAULT '',
                    report_json_path TEXT DEFAULT '',
                    events_count INTEGER DEFAULT 0,
                    network_sinks_count INTEGER DEFAULT 0,
                    keyframes_count INTEGER DEFAULT 0,
                    full_bundle TEXT DEFAULT '{}'
                )
            """)

            conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_sha256 ON sessions(sample_sha256)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_created_at ON sessions(created_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_score ON sessions(verdict_score)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_severity ON sessions(verdict_severity)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_os ON sessions(os_profile)")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS vault_iocs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    ioc_type TEXT NOT NULL,
                    ioc_value TEXT NOT NULL,
                    context TEXT DEFAULT '',
                    first_seen REAL NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_iocs_val ON vault_iocs(ioc_value)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_iocs_type ON vault_iocs(ioc_type)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_iocs_sess ON vault_iocs(session_id)")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS vault_similarity (
                    session_id TEXT PRIMARY KEY,
                    sample_sha256 TEXT NOT NULL,
                    imphash TEXT DEFAULT '',
                    ssdeep TEXT DEFAULT '',
                    tlsh TEXT DEFAULT '',
                    attack_seq_hash TEXT DEFAULT '',
                    technique_sequence TEXT DEFAULT '[]',
                    updated_at REAL NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_sim_imphash ON vault_similarity(imphash)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_sim_attack ON vault_similarity(attack_seq_hash)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_sim_sha ON vault_similarity(sample_sha256)")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS vault_forks (
                    fork_id TEXT PRIMARY KEY,
                    parent_session_id TEXT NOT NULL,
                    child_session_id TEXT NOT NULL,
                    branch_name TEXT NOT NULL,
                    forked_at_timestamp REAL NOT NULL,
                    forked_at_sec REAL NOT NULL,
                    options TEXT DEFAULT '{}',
                    created_at REAL NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_forks_parent ON vault_forks(parent_session_id)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_forks_child ON vault_forks(child_session_id)")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS vault_retro_hunts (
                    hunt_id TEXT PRIMARY KEY,
                    rule_type TEXT NOT NULL,
                    rule_title TEXT NOT NULL,
                    rule_content TEXT NOT NULL,
                    scanned_sessions_count INTEGER NOT NULL,
                    matched_sessions_count INTEGER NOT NULL,
                    execution_time_ms REAL NOT NULL,
                    matches TEXT DEFAULT '[]',
                    created_at REAL NOT NULL,
                    created_at_iso TEXT NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_retro_created ON vault_retro_hunts(created_at)")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS active_sessions (
                    session_id TEXT PRIMARY KEY,
                    qemu_pid INTEGER,
                    os_profile TEXT NOT NULL,
                    network_mode TEXT NOT NULL DEFAULT 'airgapped',
                    vnc_display INTEGER DEFAULT 0,
                    ws_port INTEGER DEFAULT 0,
                    qmp_socket_path TEXT DEFAULT '',
                    session_dir TEXT DEFAULT '',
                    started_at REAL NOT NULL,
                    state TEXT NOT NULL
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_active_sessions_state ON active_sessions(state)")

        logger.debug("Initialized Threat Vault SQLite database at %s", self.db_path)
        self.purge_test_entries()

    def purge_test_entries(self) -> int:
        """Purge all synthetic test and CI execution records from the vault."""
        test_patterns = [
            "sim_%",
            "sess_api_%",
            "sess_pipe_%",
            "sess_init_%",
            "sess_p1",
            "sess_p2",
            "sess_live_%",
            "sess_pcap_%",
            "sess_inject_%",
            "sess_keyframe_%",
            "sess_playback_%",
            "sess_teardown_%",
            "sess_to_delete",
            "sess_wh_%",
            "sess_det_1a19%",
            "cli_1a19%",
        ]
        clause = " OR ".join(["session_id LIKE ?" for _ in test_patterns])
        clause += " OR (sample_name = 'sample.bin' AND events_count = 0)"
        clause += " OR (sample_name = 'test_malware.elf' AND events_count = 0)"
        clause += " OR (sample_name = 'test_malware.sh' AND events_count = 0)"

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(f"DELETE FROM sessions WHERE {clause}", test_patterns)
            purged = cursor.rowcount
            cursor.execute("DELETE FROM vault_iocs WHERE session_id NOT IN (SELECT session_id FROM sessions)")
            cursor.execute("DELETE FROM vault_similarity WHERE session_id NOT IN (SELECT session_id FROM sessions)")
            cursor.execute("DELETE FROM vault_forks WHERE parent_session_id NOT IN (SELECT session_id FROM sessions)")
            cursor.execute("DELETE FROM vault_retro_hunts WHERE hunt_id LIKE 'hunt_test_%'")
        if purged > 0:
            logger.info("Purged %d test/synthetic records from Threat Vault at %s", purged, self.db_path)
        return purged

    def _row_to_entry(self, row: sqlite3.Row, include_bundle: bool = True) -> VaultEntry:
        """Convert a sqlite3.Row into a structured VaultEntry dataclass."""
        signatures = []
        try:
            signatures = json.loads(row["detected_signatures"]) if row["detected_signatures"] else []
        except Exception:
            pass

        techniques = []
        try:
            techniques = json.loads(row["mitre_techniques"]) if row["mitre_techniques"] else []
        except Exception:
            pass

        iocs = {}
        try:
            iocs = json.loads(row["ioc_summary"]) if row["ioc_summary"] else {}
        except Exception:
            pass

        full_bundle = {}
        if include_bundle:
            try:
                full_bundle = json.loads(row["full_bundle"]) if row["full_bundle"] else {}
            except Exception:
                pass

        return VaultEntry(
            session_id=row["session_id"],
            created_at=float(row["created_at"]),
            created_at_iso=row["created_at_iso"],
            sample_name=row["sample_name"],
            sample_sha256=row["sample_sha256"],
            sample_md5=row["sample_md5"] or "",
            sample_size=int(row["sample_size"] or 0),
            os_profile=row["os_profile"],
            verdict_score=int(row["verdict_score"]),
            verdict_severity=row["verdict_severity"],
            verdict_confidence=float(row["verdict_confidence"] or 1.0),
            detected_rat=row["detected_rat"] or "",
            detected_signatures=signatures,
            mitre_techniques=techniques,
            ioc_summary=iocs,
            report_html_path=row["report_html_path"] or "",
            report_json_path=row["report_json_path"] or "",
            events_count=int(row["events_count"] or 0),
            network_sinks_count=int(row["network_sinks_count"] or 0),
            keyframes_count=int(row["keyframes_count"] or 0),
            full_bundle=full_bundle,
        )

    def _index_session_iocs_and_similarity(
        self,
        conn: sqlite3.Connection,
        entry: VaultEntry,
        full_bundle: dict[str, Any],
    ) -> None:
        """Extract and index atomic IOCs and similarity hashes for fast cross-search."""
        conn.execute("DELETE FROM vault_iocs WHERE session_id = ?", (entry.session_id,))
        conn.execute("DELETE FROM vault_similarity WHERE session_id = ?", (entry.session_id,))

        iocs_to_insert: set[tuple[str, str, str]] = set()

        if entry.sample_sha256 and not entry.sample_sha256.startswith("sim_"):
            iocs_to_insert.add(("hash", entry.sample_sha256.lower(), "sample_sha256"))
        if entry.sample_md5:
            iocs_to_insert.add(("hash", entry.sample_md5.lower(), "sample_md5"))

        static_sa = full_bundle.get("static_analysis") or {}
        if isinstance(static_sa, dict):
            sa_hashes = static_sa.get("hashes") or {}
            if isinstance(sa_hashes, dict):
                for h_type in ("sha1", "sha256", "md5", "imphash"):
                    val = sa_hashes.get(h_type)
                    if val and isinstance(val, str):
                        iocs_to_insert.add(("hash", val.lower(), f"sample_{h_type}"))

        def _is_ignored_host(val: str) -> bool:
            v = val.strip().lower()
            return not v or v in ("127.0.0.1", "0.0.0.0", "::1", "localhost") or v.endswith(".arpa")

        def _extract_ip_and_domain(raw_text: str, hint_type: str, ctx: str) -> None:
            import ipaddress
            import re

            text = str(raw_text or "").strip()
            if not text:
                return
            if text.lower().startswith("dns query "):
                dom = text[10:].strip().split()[0].split(":")[0].rstrip(".").lower()
                if not _is_ignored_host(dom):
                    try:
                        ipaddress.ip_address(dom)
                        iocs_to_insert.add(("ip", dom, ctx))
                    except ValueError:
                        if "." in dom:
                            iocs_to_insert.add(("domain", dom, ctx))
                return

            # Pull any explicit IPv4 literals (ignoring ports)
            ipv4_hits = re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text)
            for ip_hit in ipv4_hits:
                try:
                    ipaddress.ip_address(ip_hit)
                    if not _is_ignored_host(ip_hit):
                        iocs_to_insert.add(("ip", ip_hit, ctx))
                except ValueError:
                    pass

            if hint_type in ("domain", "url"):
                cleaned = re.sub(r"^https?://", "", text, flags=re.IGNORECASE).split("/")[0].split(":")[0].strip().lower()
                if cleaned and "." in cleaned and not _is_ignored_host(cleaned):
                    try:
                        ipaddress.ip_address(cleaned)
                    except ValueError:
                        iocs_to_insert.add(("domain", cleaned, ctx))
                if text.lower().startswith(("http://", "https://")):
                    iocs_to_insert.add(("url", text, ctx))

        ioc_sum = entry.ioc_summary or {}
        if isinstance(ioc_sum, dict):
            for ip in (ioc_sum.get("ips") or ioc_sum.get("ipv4") or []):
                if ip and isinstance(ip, str):
                    _extract_ip_and_domain(ip, "ip", "ioc_summary")
            for domain in (ioc_sum.get("domains") or []):
                if domain and isinstance(domain, str):
                    _extract_ip_and_domain(domain, "domain", "ioc_summary")
            for url in (ioc_sum.get("urls") or []):
                if url and isinstance(url, str):
                    _extract_ip_and_domain(url, "url", "ioc_summary")
            for net_item in (ioc_sum.get("network") or []):
                if isinstance(net_item, dict):
                    ntype = str(net_item.get("type") or "").lower()
                    nval = str(net_item.get("value") or "").strip()
                    nproto = str(net_item.get("protocol") or "net").lower()
                    if nval:
                        _extract_ip_and_domain(nval, "ip" if ntype == "ipv4" else ntype, f"ioc_{nproto}")
            for hash_val in (ioc_sum.get("hashes") or []):
                if hash_val and isinstance(hash_val, str):
                    iocs_to_insert.add(("hash", hash_val.strip().lower(), "ioc_summary"))
            for mutex in (ioc_sum.get("mutexes") or []):
                if mutex and isinstance(mutex, str):
                    iocs_to_insert.add(("mutex", mutex.strip(), "ioc_summary"))
            for reg in (ioc_sum.get("registry_keys") or ioc_sum.get("registry") or []):
                if reg and isinstance(reg, str):
                    iocs_to_insert.add(("registry", reg.strip(), "ioc_summary"))
            for ja3 in (ioc_sum.get("ja3_hashes") or ioc_sum.get("ja3") or []):
                if ja3 and isinstance(ja3, str):
                    iocs_to_insert.add(("ja3", ja3.strip().lower(), "ioc_summary"))

        sinks = full_bundle.get("network_sinks") or []
        if isinstance(sinks, list):
            for s in sinks:
                if isinstance(s, dict):
                    sproto = str(s.get("type") or s.get("protocol") or "tcp").lower()
                    rip = s.get("remote_ip") or s.get("dst_ip")
                    if rip and isinstance(rip, str):
                        _extract_ip_and_domain(rip, "ip", f"sink_{sproto}")
                    headers = s.get("headers") if isinstance(s.get("headers"), dict) else {}
                    host_hdr = headers.get("host") or headers.get("Host") or ""
                    domain = s.get("domain") or s.get("hostname") or s.get("sni") or host_hdr
                    if domain and isinstance(domain, str):
                        _extract_ip_and_domain(domain, "domain", f"sink_{sproto}")
                    req_str = str(s.get("request") or "").strip()
                    if req_str:
                        _extract_ip_and_domain(req_str, "domain" if sproto == "dns" else sproto, f"sink_{sproto}")
                        if sproto in ("http", "https") and host_hdr:
                            parts = req_str.split()
                            path_part = parts[1] if len(parts) >= 2 and parts[0].upper() in ("GET", "POST", "PUT", "HEAD", "DELETE") else (req_str if req_str.startswith("/") else "")
                            if path_part.startswith("/"):
                                iocs_to_insert.add(("url", f"{sproto}://{host_hdr}{path_part}", f"sink_{sproto}"))
                    ja3 = s.get("ja3")
                    if ja3 and isinstance(ja3, str):
                        iocs_to_insert.add(("ja3", ja3.strip().lower(), "sink_ja3"))

        if iocs_to_insert:
            ioc_rows = [
                (entry.session_id, itype, ival, icontext, entry.created_at)
                for itype, ival, icontext in iocs_to_insert
                if ival
            ]
            conn.executemany(
                """
                INSERT INTO vault_iocs (session_id, ioc_type, ioc_value, context, first_seen)
                VALUES (?, ?, ?, ?, ?)
                """,
                ioc_rows,
            )

        imphash = ""
        ssdeep_val = ""
        tlsh_val = ""
        if isinstance(static_sa, dict):
            sa_hashes = static_sa.get("hashes") or {}
            sim_hashes = static_sa.get("similarity_hashes") or {}
            imphash = str(sim_hashes.get("imphash") or sa_hashes.get("imphash") or "")
            ssdeep_val = str(sim_hashes.get("ssdeep") or sa_hashes.get("ssdeep") or "")
            tlsh_val = str(sim_hashes.get("tlsh") or sa_hashes.get("tlsh") or "")

        from ..analysis.similarity import compute_attack_sequence_hash
        tech_list = entry.mitre_techniques or full_bundle.get("verdict", {}).get("mitreTechniques") or []
        attack_seq_hash, tech_seq = compute_attack_sequence_hash(tech_list)

        conn.execute(
            """
            INSERT OR REPLACE INTO vault_similarity (
                session_id, sample_sha256, imphash, ssdeep, tlsh,
                attack_seq_hash, technique_sequence, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry.session_id,
                entry.sample_sha256,
                imphash,
                ssdeep_val,
                tlsh_val,
                attack_seq_hash,
                json.dumps(tech_seq),
                entry.created_at,
            ),
        )

    def archive_entry(self, entry: VaultEntry) -> VaultEntry:
        """Insert or update a complete VaultEntry directly into the database."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO sessions (
                    session_id, created_at, created_at_iso, sample_name, sample_sha256,
                    sample_md5, sample_size, os_profile, verdict_score, verdict_severity,
                    verdict_confidence, detected_rat, detected_signatures, mitre_techniques,
                    ioc_summary, report_html_path, report_json_path, events_count,
                    network_sinks_count, keyframes_count, full_bundle
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.session_id,
                    entry.created_at,
                    entry.created_at_iso,
                    entry.sample_name,
                    entry.sample_sha256,
                    entry.sample_md5,
                    entry.sample_size,
                    entry.os_profile,
                    entry.verdict_score,
                    entry.verdict_severity,
                    entry.verdict_confidence,
                    entry.detected_rat,
                    json.dumps(entry.detected_signatures),
                    json.dumps(entry.mitre_techniques),
                    json.dumps(entry.ioc_summary),
                    entry.report_html_path,
                    entry.report_json_path,
                    entry.events_count,
                    entry.network_sinks_count,
                    entry.keyframes_count,
                    json.dumps(entry.full_bundle),
                ),
            )
            self._index_session_iocs_and_similarity(conn, entry, entry.full_bundle or {})
        return entry

    def archive_session(self, session: Any) -> VaultEntry:
        """Extract all intelligence from an active or finished session and write to vault."""
        now = time.time()
        now_iso = datetime.now(timezone.utc).isoformat()

        # Extract sample metadata
        sample_name = "sample.bin"
        sample_sha256 = ""
        sample_md5 = ""
        sample_size = 0

        if hasattr(session, "config") and session.config:
            if getattr(session.config, "sample_path", None):
                sample_name = session.config.sample_path.name
                if session.config.sample_path.exists():
                    try:
                        sample_size = session.config.sample_path.stat().st_size
                    except Exception:
                        pass
            elif getattr(session.config, "sample_name", None):
                sample_name = session.config.sample_name

        if sample_name == "sample.bin" and getattr(session, "sample_name", None):
            sample_name = session.sample_name

        if getattr(session, "phishing_result", None) and session.phishing_result:
            sample_name = session.phishing_result.target_url or sample_name

        if getattr(session, "static_result", None) and session.static_result:
            sample_sha256 = session.static_result.hashes.get("sha256", "")
            sample_md5 = session.static_result.hashes.get("md5", "")
            sample_size = session.static_result.size_bytes or sample_size

        if not sample_sha256 and hasattr(session, "session_id"):
            sample_sha256 = f"sim_{session.session_id[:16]}"

        os_prof = "linux_alpine"
        if hasattr(session, "config") and hasattr(session.config, "os_profile"):
            val = getattr(session.config.os_profile, "value", str(session.config.os_profile))
            os_prof = str(val)

        # Calculate verdict
        if hasattr(session, "get_verdict"):
            verdict = session.get_verdict()
        elif hasattr(session, "calculate_verdict"):
            verdict = session.calculate_verdict()
        else:
            from ..analysis.verdict import calculate_verdict
            verdict = calculate_verdict(
                events=getattr(session, "events_history", []),
                network_sinks=getattr(session, "network_sinks", []),
                sample_name=getattr(session, "sample_name", None),
            )
        score = verdict.score
        severity = verdict.verdict.value if hasattr(verdict.verdict, "value") else str(verdict.verdict)
        confidence = verdict.confidence
        detected_signatures = list(
            getattr(verdict, "detectedSignatures", getattr(verdict, "detected_signatures", []))
        )
        mitre_raw = getattr(verdict, "mitreTechniques", getattr(verdict, "mitre_techniques", []))
        mitre_techs = [
            t.to_dict() if hasattr(t, "to_dict") else t for t in mitre_raw
        ]
        ext_cfg = getattr(verdict, "extractedConfigs", getattr(verdict, "extracted_configs", {})) or {}
        detected_rat = ext_cfg.get("family", "")

        # IOCs
        iocs = session.get_iocs().to_dict() if hasattr(session, "get_iocs") else {}

        # Counts
        events_hist = getattr(session, "events_history", [])
        events_count = len(events_hist)
        sinks = getattr(session, "network_sinks", [])
        sinks_count = len(sinks)
        kfs = getattr(session, "keyframes", [])
        kfs_count = len(kfs)

        # Report paths
        html_path = ""
        json_path = ""
        if hasattr(session, "session_dir") and session.session_dir.exists():
            h_p = session.session_dir / "report.html"
            j_p = session.session_dir / "report.json"
            if h_p.exists():
                html_path = str(h_p)
            if j_p.exists():
                json_path = str(j_p)

        # Reconstruct process tree cleanly for durable bundle storage
        from ..analysis.correlator import build_process_tree
        from ..telemetry.models import GuestEvent, NetworkSinkEntry

        norm_events = [ev if not isinstance(ev, dict) else GuestEvent.from_dict(ev) for ev in events_hist]
        norm_sinks = [s if not isinstance(s, dict) else NetworkSinkEntry.from_dict(s) for s in sinks]
        process_tree_nodes = build_process_tree(norm_events, network_sinks=norm_sinks)

        # Full rehydration bundle
        # Analyst Notes (persist with full_bundle across directory pruning)
        archived_notes: list[dict[str, Any]] = []
        if hasattr(session, "session_dir") and session.session_dir.exists():
            try:
                from ..telemetry.annotations import load_notes
                archived_notes = [
                    n.to_dict()
                    for n in load_notes(session.session_dir, session_id=session.session_id)
                ]
            except Exception:
                archived_notes = []

        full_bundle = {
            "session_id": session.session_id,
            "sample_name": sample_name,
            "sample_sha256": sample_sha256,
            "sample_md5": sample_md5,
            "sample_size": sample_size,
            "os_profile": os_prof,
            "verdict": {
                "verdict": severity,
                "score": score,
                "confidence": confidence,
                "detectedSignatures": detected_signatures,
                "mitreTechniques": mitre_techs,
                "extractedConfigs": ext_cfg,
                "score_breakdown": list(getattr(verdict, "score_breakdown", []) or []),
                "blind_spots": list(getattr(verdict, "blind_spots", []) or []),
                "evasionScorecard": dict(getattr(verdict, "evasionScorecard", {}) or {}),
            },
            "process_tree": [
                node.to_dict() if hasattr(node, "to_dict") else node
                for node in process_tree_nodes
            ],
            "events": [ev.to_dict() if hasattr(ev, "to_dict") else ev for ev in events_hist],
            "network_sinks": [s.to_dict() if hasattr(s, "to_dict") else s for s in sinks],
            "keyframes": kfs,
            "iocs": iocs,
            "dropped_artifacts": [
                art.to_dict() if hasattr(art, "to_dict") else art
                for art in getattr(session, "dropped_artifacts", {}).values()
            ],
            "honey_vault": (
                session.honey_vault.get_summary()
                if getattr(session, "honey_vault", None) and hasattr(session.honey_vault, "get_summary")
                else {}
            ),
            "notes": archived_notes,
            "static_analysis": (
                session.static_result.to_dict()
                if getattr(session, "static_result", None) and hasattr(session.static_result, "to_dict")
                else (
                    getattr(session, "static_result", None)
                    if isinstance(getattr(session, "static_result", None), dict)
                    else None
                )
            ),
        }

        entry = VaultEntry(
            session_id=session.session_id,
            created_at=now,
            created_at_iso=now_iso,
            sample_name=sample_name,
            sample_sha256=sample_sha256,
            sample_md5=sample_md5,
            sample_size=sample_size,
            os_profile=os_prof,
            verdict_score=score,
            verdict_severity=severity.upper(),
            verdict_confidence=confidence,
            detected_rat=detected_rat,
            detected_signatures=detected_signatures,
            mitre_techniques=mitre_techs,
            ioc_summary=iocs,
            report_html_path=html_path,
            report_json_path=json_path,
            events_count=events_count,
            network_sinks_count=sinks_count,
            keyframes_count=kfs_count,
            full_bundle=full_bundle,
        )

        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO sessions (
                    session_id, created_at, created_at_iso, sample_name, sample_sha256,
                    sample_md5, sample_size, os_profile, verdict_score, verdict_severity,
                    verdict_confidence, detected_rat, detected_signatures, mitre_techniques,
                    ioc_summary, report_html_path, report_json_path, events_count,
                    network_sinks_count, keyframes_count, full_bundle
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.session_id,
                    entry.created_at,
                    entry.created_at_iso,
                    entry.sample_name,
                    entry.sample_sha256,
                    entry.sample_md5,
                    entry.sample_size,
                    entry.os_profile,
                    entry.verdict_score,
                    entry.verdict_severity,
                    entry.verdict_confidence,
                    entry.detected_rat,
                    json.dumps(entry.detected_signatures),
                    json.dumps(entry.mitre_techniques),
                    json.dumps(entry.ioc_summary),
                    entry.report_html_path,
                    entry.report_json_path,
                    entry.events_count,
                    entry.network_sinks_count,
                    entry.keyframes_count,
                    json.dumps(entry.full_bundle),
                ),
            )
            self._index_session_iocs_and_similarity(conn, entry, full_bundle)

        logger.info(
            "Archived session %s in Threat Vault (Score: %d, Verdict: %s)",
            entry.session_id,
            entry.verdict_score,
            entry.verdict_severity,
        )
        return entry

    def archive_report_data(
        self,
        report_data: dict[str, Any],
        html_path: str = "",
        json_path: str = "",
    ) -> VaultEntry:
        """Archive directly from structured report dictionary."""
        now = time.time()
        now_iso = datetime.now(timezone.utc).isoformat()

        session_id = report_data.get("session_id", f"sess_{int(now)}")
        sample = report_data.get("sample") or {}
        sample_name = sample.get("name", "sample.bin")
        hashes = sample.get("hashes") or {}
        sample_sha256 = hashes.get("sha256", f"sim_{session_id[:16]}")
        sample_md5 = hashes.get("md5", "")
        sample_size = sample.get("size_bytes", 0)
        os_prof = str(report_data.get("os_profile") or sample.get("os_profile") or "linux_alpine")

        verdict_data = report_data.get("verdict") or {}
        score = verdict_data.get("score", 0)
        severity = str(verdict_data.get("verdict", "CLEAN")).upper()
        confidence = verdict_data.get("confidence", 1.0)
        detected_signatures = list(
            verdict_data.get("detectedSignatures") or verdict_data.get("detected_signatures") or []
        )
        mitre_techs = list(
            verdict_data.get("mitreTechniques") or verdict_data.get("mitre_techniques") or []
        )
        ext_cfg = verdict_data.get("extractedConfigs") or verdict_data.get("extracted_configs") or {}
        detected_rat = str(ext_cfg.get("family") or "") if isinstance(ext_cfg, dict) else ""

        iocs = report_data.get("iocs") or {}
        events = (
            report_data.get("events")
            if isinstance(report_data.get("events"), list)
            else (report_data.get("timeline") or [])
        )
        timeline = (
            report_data.get("timeline")
            if isinstance(report_data.get("timeline"), list)
            else list(events)
        )
        notes = report_data.get("notes") if isinstance(report_data.get("notes"), list) else []
        kfs = report_data.get("keyframes") or []
        sinks = report_data.get("network_sinks") or []

        normalized_bundle = dict(report_data)
        normalized_bundle["events"] = list(events)
        normalized_bundle["timeline"] = list(timeline)
        normalized_bundle["notes"] = list(notes)

        entry = VaultEntry(
            session_id=session_id,
            created_at=now,
            created_at_iso=now_iso,
            sample_name=sample_name,
            sample_sha256=sample_sha256,
            sample_md5=sample_md5,
            sample_size=sample_size,
            os_profile=os_prof,
            verdict_score=score,
            verdict_severity=severity,
            verdict_confidence=confidence,
            detected_rat=detected_rat,
            detected_signatures=detected_signatures,
            mitre_techniques=mitre_techs,
            ioc_summary=iocs,
            report_html_path=html_path,
            report_json_path=json_path,
            events_count=len(events),
            network_sinks_count=len(sinks),
            keyframes_count=len(kfs),
            full_bundle=normalized_bundle,
        )

        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO sessions (
                    session_id, created_at, created_at_iso, sample_name, sample_sha256,
                    sample_md5, sample_size, os_profile, verdict_score, verdict_severity,
                    verdict_confidence, detected_rat, detected_signatures, mitre_techniques,
                    ioc_summary, report_html_path, report_json_path, events_count,
                    network_sinks_count, keyframes_count, full_bundle
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.session_id,
                    entry.created_at,
                    entry.created_at_iso,
                    entry.sample_name,
                    entry.sample_sha256,
                    entry.sample_md5,
                    entry.sample_size,
                    entry.os_profile,
                    entry.verdict_score,
                    entry.verdict_severity,
                    entry.verdict_confidence,
                    entry.detected_rat,
                    json.dumps(entry.detected_signatures),
                    json.dumps(entry.mitre_techniques),
                    json.dumps(entry.ioc_summary),
                    entry.report_html_path,
                    entry.report_json_path,
                    entry.events_count,
                    entry.network_sinks_count,
                    entry.keyframes_count,
                    json.dumps(entry.full_bundle),
                ),
            )
            self._index_session_iocs_and_similarity(conn, entry, normalized_bundle)
        return entry

    def list_entries(
        self,
        query: str = "",
        severity: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[VaultEntry], int]:
        """Search and paginate archived detonation sessions.

        Returns (entries, total_matching_count).
        """
        conditions: list[str] = []
        params: list[Any] = []

        if query.strip():
            q_like = f"%{query.strip()}%"
            conditions.append(
                """(
                    sample_name LIKE ? OR
                    sample_sha256 LIKE ? OR
                    session_id LIKE ? OR
                    detected_rat LIKE ? OR
                    detected_signatures LIKE ? OR
                    mitre_techniques LIKE ? OR
                    ioc_summary LIKE ?
                )"""
            )
            params.extend([q_like, q_like, q_like, q_like, q_like, q_like, q_like])

        if severity and severity.strip() and severity.lower() != "all":
            conditions.append("LOWER(verdict_severity) = LOWER(?)")
            params.append(severity.strip())

        where_clause = ""
        if conditions:
            where_clause = "WHERE " + " AND ".join(conditions)

        count_sql = f"SELECT COUNT(*) as total FROM sessions {where_clause}"
        select_sql = f"""
            SELECT session_id, created_at, created_at_iso, sample_name, sample_sha256,
                   sample_md5, sample_size, os_profile, verdict_score, verdict_severity,
                   verdict_confidence, detected_rat, detected_signatures, mitre_techniques,
                   ioc_summary, report_html_path, report_json_path, events_count,
                   network_sinks_count, keyframes_count
            FROM sessions
            {where_clause}
            ORDER BY created_at DESC
            LIMIT ? OFFSET ?
        """

        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(count_sql, params)
            total = cursor.fetchone()["total"]

            fetch_params = list(params)
            fetch_params.extend([limit, offset])
            cursor.execute(select_sql, fetch_params)
            rows = cursor.fetchall()
            entries = [self._row_to_entry(r, include_bundle=False) for r in rows]

        return entries, total

    def get_entry(self, session_id: str, include_bundle: bool = True) -> VaultEntry | None:
        """Retrieve a specific detonation entry by its session_id."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,))
            row = cursor.fetchone()
            if not row:
                return None
            return self._row_to_entry(row, include_bundle=include_bundle)

    def get_entry_notes(self, session_id: str) -> list[dict[str, Any]]:
        """Retrieve archived analyst notes from full_bundle for a vaulted session."""
        entry = self.get_entry(session_id, include_bundle=True)
        if not entry or not isinstance(entry.full_bundle, dict):
            return []
        notes = entry.full_bundle.get("notes")
        return list(notes) if isinstance(notes, list) else []

    def sync_entry_notes(self, session_id: str, notes: list[dict[str, Any]]) -> bool:
        """Synchronize analyst notes into an archived session's full_bundle."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT full_bundle FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if not row:
                return False
            bundle: dict[str, Any] = {}
            raw = row["full_bundle"]
            if raw:
                try:
                    loaded = json.loads(raw)
                    if isinstance(loaded, dict):
                        bundle = loaded
                except Exception:
                    bundle = {}
            bundle["notes"] = notes
            conn.execute(
                "UPDATE sessions SET full_bundle = ? WHERE session_id = ?",
                (json.dumps(bundle), session_id),
            )
            return True

    def delete_entry(self, session_id: str) -> bool:
        """Delete an archived session record from the vault."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM vault_iocs WHERE session_id = ?", (session_id,))
            cursor.execute("DELETE FROM vault_similarity WHERE session_id = ?", (session_id,))
            cursor.execute("DELETE FROM vault_forks WHERE parent_session_id = ? OR child_session_id = ?", (session_id, session_id))
            cursor.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
            return cursor.rowcount > 0

    def clear_entries(self, older_than_days: int | None = None) -> list[str]:
        """Clear all or aged sessions from the vault and return deleted session IDs."""
        with self._connect() as conn:
            cursor = conn.cursor()
            if older_than_days is not None and older_than_days > 0:
                cutoff_ts = time.time() - (older_than_days * 86400)
                cursor.execute("SELECT session_id FROM sessions WHERE created_at < ?", (cutoff_ts,))
            else:
                cursor.execute("SELECT session_id FROM sessions")
            session_ids = [row["session_id"] for row in cursor.fetchall()]

            for sid in session_ids:
                cursor.execute("DELETE FROM vault_iocs WHERE session_id = ?", (sid,))
                cursor.execute("DELETE FROM vault_similarity WHERE session_id = ?", (sid,))
                cursor.execute("DELETE FROM vault_forks WHERE parent_session_id = ? OR child_session_id = ?", (sid, sid))
                cursor.execute("DELETE FROM sessions WHERE session_id = ?", (sid,))
            return session_ids

    def get_stats(self) -> dict[str, Any]:
        """Calculate aggregation metrics for dashboard analytics."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) as total FROM sessions")
            total = cursor.fetchone()["total"]

            cursor.execute("SELECT COUNT(*) as mal FROM sessions WHERE UPPER(verdict_severity) = 'MALICIOUS'")
            malicious = cursor.fetchone()["mal"]

            cursor.execute("SELECT COUNT(*) as susp FROM sessions WHERE UPPER(verdict_severity) = 'SUSPICIOUS'")
            suspicious = cursor.fetchone()["susp"]

            cursor.execute("SELECT COUNT(*) as clean FROM sessions WHERE UPPER(verdict_severity) IN ('CLEAN', 'INFO')")
            clean = cursor.fetchone()["clean"]

            cursor.execute("SELECT COUNT(DISTINCT sample_sha256) as unique_samples FROM sessions")
            unique_samples = cursor.fetchone()["unique_samples"]

        return {
            "total_detonations": total,
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "clean_count": clean,
            "unique_samples": unique_samples,
        }

    def record_fork(
        self,
        parent_session_id: str,
        child_session_id: str,
        branch_name: str,
        forked_at_timestamp: float,
        forked_at_sec: float,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Index a parent-child session fork relation into Threat Vault."""
        fork_id = f"fork_{uuid.uuid4().hex[:10]}"
        now = time.time()
        opts_json = json.dumps(options or {})
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO vault_forks
                (fork_id, parent_session_id, child_session_id, branch_name, forked_at_timestamp, forked_at_sec, options, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fork_id,
                    parent_session_id,
                    child_session_id,
                    branch_name,
                    forked_at_timestamp,
                    forked_at_sec,
                    opts_json,
                    now,
                ),
            )
        return {
            "fork_id": fork_id,
            "parent_session_id": parent_session_id,
            "child_session_id": child_session_id,
            "branch_name": branch_name,
            "forked_at_timestamp": forked_at_timestamp,
            "forked_at_sec": round(forked_at_sec, 2),
            "options": options or {},
        }

    def get_forks_for_session(self, parent_session_id: str) -> list[dict[str, Any]]:
        """Retrieve all child branches forked from a parent session."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM vault_forks WHERE parent_session_id = ? ORDER BY created_at ASC",
                (parent_session_id,),
            )
            rows = cursor.fetchall()
            forks = []
            for r in rows:
                opts = {}
                try:
                    opts = json.loads(r["options"]) if r["options"] else {}
                except Exception:
                    pass
                forks.append({
                    "fork_id": r["fork_id"],
                    "parent_session_id": r["parent_session_id"],
                    "child_session_id": r["child_session_id"],
                    "branch_name": r["branch_name"],
                    "forked_at_timestamp": r["forked_at_timestamp"],
                    "forked_at_sec": round(r["forked_at_sec"], 2),
                    "options": opts,
                    "created_at": r["created_at"],
                })
            return forks

    def record_retro_hunt(
        self,
        hunt_id: str,
        rule_type: str,
        rule_title: str,
        rule_content: str,
        scanned_sessions_count: int,
        matched_sessions_count: int,
        execution_time_ms: float,
        matches: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Index a completed retrospective rule hunt."""
        now = time.time()
        now_iso = datetime.now(timezone.utc).isoformat()
        matches_json = json.dumps(matches or [])
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO vault_retro_hunts
                (hunt_id, rule_type, rule_title, rule_content, scanned_sessions_count, matched_sessions_count, execution_time_ms, matches, created_at, created_at_iso)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hunt_id,
                    rule_type,
                    rule_title,
                    rule_content,
                    scanned_sessions_count,
                    matched_sessions_count,
                    execution_time_ms,
                    matches_json,
                    now,
                    now_iso,
                ),
            )
        return {
            "hunt_id": hunt_id,
            "rule_type": rule_type,
            "rule_title": rule_title,
            "scanned_sessions_count": scanned_sessions_count,
            "matched_sessions_count": matched_sessions_count,
            "execution_time_ms": execution_time_ms,
            "matches": matches,
            "created_at": now,
            "created_at_iso": now_iso,
        }

    def get_retro_hunt_history(self, limit: int = 50) -> list[dict[str, Any]]:
        """Retrieve recent retrospective rule hunts."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM vault_retro_hunts ORDER BY created_at DESC LIMIT ?",
                (limit,),
            )
            rows = cursor.fetchall()
            history = []
            for r in rows:
                matches_list = []
                try:
                    matches_list = json.loads(r["matches"]) if r["matches"] else []
                except Exception:
                    pass
                history.append({
                    "hunt_id": r["hunt_id"],
                    "rule_type": r["rule_type"],
                    "rule_title": r["rule_title"],
                    "rule_content": r["rule_content"],
                    "scanned_sessions_count": r["scanned_sessions_count"],
                    "matched_sessions_count": r["matched_sessions_count"],
                    "execution_time_ms": r["execution_time_ms"],
                    "matches": matches_list,
                    "created_at": r["created_at"],
                    "created_at_iso": r["created_at_iso"],
                })
            return history

    def clear_retro_hunt_history(self) -> int:
        """Clear all historical retrospective threat hunt records."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM vault_retro_hunts")
            return cursor.rowcount

    def upsert_active_session(
        self,
        session_id: str,
        qemu_pid: int | None,
        os_profile: str,
        network_mode: str = "airgapped",
        vnc_display: int = 0,
        ws_port: int = 0,
        qmp_socket_path: str = "",
        session_dir: str = "",
        started_at: float | None = None,
        state: str = "interacting",
    ) -> None:
        """Persist or update an active QEMU microVM lease in active_sessions."""
        ts = started_at if started_at is not None else time.time()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO active_sessions (
                    session_id, qemu_pid, os_profile, network_mode, vnc_display,
                    ws_port, qmp_socket_path, session_dir, started_at, state
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    qemu_pid = excluded.qemu_pid,
                    os_profile = excluded.os_profile,
                    network_mode = excluded.network_mode,
                    vnc_display = excluded.vnc_display,
                    ws_port = excluded.ws_port,
                    qmp_socket_path = excluded.qmp_socket_path,
                    session_dir = excluded.session_dir,
                    started_at = excluded.started_at,
                    state = excluded.state
                """,
                (
                    session_id,
                    qemu_pid,
                    os_profile,
                    network_mode,
                    vnc_display,
                    ws_port,
                    qmp_socket_path,
                    session_dir,
                    ts,
                    state,
                ),
            )

    def remove_active_session(self, session_id: str) -> bool:
        """Delete an active QEMU microVM lease row after clean/reclaimed teardown."""
        with self._connect() as conn:
            cur = conn.cursor()
            cur.execute("DELETE FROM active_sessions WHERE session_id = ?", (session_id,))
            return cur.rowcount > 0

    def list_active_sessions(self) -> list[dict[str, Any]]:
        """List all persisted active_sessions leases ordered by started_at."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM active_sessions ORDER BY started_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

