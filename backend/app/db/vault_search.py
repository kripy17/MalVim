"""MalVim Threat Vault Cross-Pivot Search & Fuzzy Similarity Lookup.

Executes sub-second relational indicator cross-pivots and pairwise behavioral
similarity queries across historical detonation sessions stored in SQLite.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..analysis.similarity import (
    SimilarityHashes,
    calculate_similarity_score,
)
from ..core.config import settings
from ..db.vault import ThreatVault

logger = logging.getLogger("malvim.db.vault_search")


@dataclass
class VaultPivotMatch:
    """Relational indicator match spanning historical detonation sessions."""

    session_id: str
    sample_name: str
    sample_sha256: str
    ioc_type: str
    ioc_value: str
    verdict_severity: str
    verdict_score: int
    created_at: float
    context: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _get_connection(db_path: Path | str | None = None) -> sqlite3.Connection:
    """Establish connection to Threat Vault SQLite database, ensuring tables exist."""
    target_path = Path(db_path) if db_path else settings.VAULT_DB_PATH
    # Ensure ThreatVault initializes tables if not already initialized
    ThreatVault.get_instance(db_path=target_path)
    conn = sqlite3.connect(str(target_path), timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def search_vault_cross_pivots(
    query: str,
    ioc_type: str = "all",
    limit: int = 50,
    db_path: Path | str | None = None,
) -> list[VaultPivotMatch]:
    """Execute high-velocity indexed indicator search across historical vault runs.

    Sub-second response guaranteed via indexed `vault_iocs` table.
    """
    clean_q = query.strip()
    if not clean_q:
        return []

    # Case-insensitive indicator matching
    clean_q_lower = clean_q.lower()
    like_pattern = f"%{clean_q_lower}%"

    conditions: list[str] = []
    params: list[Any] = []

    # IOC Type filtering
    clean_type = ioc_type.strip().lower()
    if clean_type != "all" and clean_type:
        conditions.append("i.ioc_type = ?")
        params.append(clean_type)

    # Indicator value matching: exact match or substring
    conditions.append("(LOWER(i.ioc_value) = ? OR LOWER(i.ioc_value) LIKE ?)")
    params.extend([clean_q_lower, like_pattern])

    where_clause = "WHERE " + " AND ".join(conditions)

    sql = f"""
        SELECT i.session_id, s.sample_name, s.sample_sha256, i.ioc_type, i.ioc_value,
               s.verdict_severity, s.verdict_score, s.created_at, i.context
        FROM vault_iocs i
        JOIN sessions s ON i.session_id = s.session_id
        {where_clause}
        ORDER BY s.created_at DESC
        LIMIT ?
    """
    params.append(limit)

    conn = _get_connection(db_path)
    try:
        cursor = conn.cursor()
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        return [
            VaultPivotMatch(
                session_id=r["session_id"],
                sample_name=r["sample_name"],
                sample_sha256=r["sample_sha256"],
                ioc_type=r["ioc_type"],
                ioc_value=r["ioc_value"],
                verdict_severity=r["verdict_severity"],
                verdict_score=int(r["verdict_score"]),
                created_at=float(r["created_at"]),
                context=r["context"] or "",
            )
            for r in rows
        ]
    finally:
        conn.close()


def find_similar_sessions(
    session_id: str,
    limit: int = 10,
    min_score: float = 10.0,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Find historically similar sessions using fuzzy (ssdeep, TLSH, imphash) and behavioral hashes."""
    conn = _get_connection(db_path)
    try:
        cursor = conn.cursor()

        # 1. Fetch source session similarity profile
        cursor.execute(
            """
            SELECT session_id, sample_sha256, imphash, ssdeep, tlsh, attack_seq_hash, technique_sequence
            FROM vault_similarity
            WHERE session_id = ?
            """,
            (session_id,),
        )
        src_row = cursor.fetchone()
        if not src_row:
            return []

        try:
            src_techs = json.loads(src_row["technique_sequence"]) if src_row["technique_sequence"] else []
        except Exception:
            src_techs = []

        src_hashes = SimilarityHashes(
            imphash=src_row["imphash"] or "",
            ssdeep=src_row["ssdeep"] or "",
            tlsh=src_row["tlsh"] or "",
            attack_sequence_hash=src_row["attack_seq_hash"] or "",
            technique_sequence=src_techs,
        )

        # 2. Fetch candidate sessions from vault_similarity joined with sessions
        cursor.execute(
            """
            SELECT vs.session_id, vs.sample_sha256, vs.imphash, vs.ssdeep, vs.tlsh,
                   vs.attack_seq_hash, vs.technique_sequence,
                   s.sample_name, s.verdict_severity, s.verdict_score, s.created_at
            FROM vault_similarity vs
            JOIN sessions s ON vs.session_id = s.session_id
            WHERE vs.session_id != ?
            ORDER BY s.created_at DESC
            LIMIT 200
            """,
            (session_id,),
        )
        candidates = cursor.fetchall()

        results: list[dict[str, Any]] = []
        for cand in candidates:
            try:
                cand_techs = json.loads(cand["technique_sequence"]) if cand["technique_sequence"] else []
            except Exception:
                cand_techs = []

            cand_hashes = SimilarityHashes(
                imphash=cand["imphash"] or "",
                ssdeep=cand["ssdeep"] or "",
                tlsh=cand["tlsh"] or "",
                attack_sequence_hash=cand["attack_seq_hash"] or "",
                technique_sequence=cand_techs,
            )

            cmp_res = calculate_similarity_score(src_hashes, cand_hashes)
            if cmp_res.overall_score >= min_score or cmp_res.imphash_match or cmp_res.attack_sequence_match:
                results.append({
                    "session_id": cand["session_id"],
                    "sample_name": cand["sample_name"],
                    "sample_sha256": cand["sample_sha256"],
                    "verdict_severity": cand["verdict_severity"],
                    "verdict_score": int(cand["verdict_score"]),
                    "created_at": float(cand["created_at"]),
                    "similarity_score": cmp_res.overall_score,
                    "imphash_match": cmp_res.imphash_match,
                    "ssdeep_score": cmp_res.ssdeep_score,
                    "tlsh_score": cmp_res.tlsh_score,
                    "attack_sequence_score": cmp_res.attack_sequence_score,
                    "attack_sequence_match": cmp_res.attack_sequence_match,
                })

        # Sort by composite similarity score descending
        results.sort(key=lambda x: x["similarity_score"], reverse=True)
        return results[:limit]
    finally:
        conn.close()


def get_session_cross_pivots(
    session_id: str,
    limit: int = 50,
    db_path: Path | str | None = None,
) -> list[dict[str, Any]]:
    """Retrieve all cross-session indicator linkages for a specific detonation session."""
    conn = _get_connection(db_path)
    try:
        cursor = conn.cursor()

        # 1. Retrieve all indicators of this session
        cursor.execute(
            """
            SELECT DISTINCT ioc_type, ioc_value
            FROM vault_iocs
            WHERE session_id = ?
            """,
            (session_id,),
        )
        session_iocs = cursor.fetchall()
        if not session_iocs:
            return []

        # 2. For each indicator, find other matching sessions
        ioc_values = [r["ioc_value"] for r in session_iocs]
        if not ioc_values:
            return []

        # Query other sessions containing any of these indicators
        placeholders = ",".join(["?" for _ in ioc_values])
        sql = f"""
            SELECT i.session_id, s.sample_name, s.sample_sha256, i.ioc_type, i.ioc_value,
                   s.verdict_severity, s.verdict_score, s.created_at, i.context
            FROM vault_iocs i
            JOIN sessions s ON i.session_id = s.session_id
            WHERE i.session_id != ? AND i.ioc_value IN ({placeholders})
            ORDER BY s.created_at DESC
            LIMIT ?
        """
        params: list[Any] = [session_id]
        params.extend(ioc_values)
        params.append(limit)

        cursor.execute(sql, params)
        rows = cursor.fetchall()

        return [
            {
                "session_id": r["session_id"],
                "sample_name": r["sample_name"],
                "sample_sha256": r["sample_sha256"],
                "matched_ioc_type": r["ioc_type"],
                "matched_ioc_value": r["ioc_value"],
                "verdict_severity": r["verdict_severity"],
                "verdict_score": int(r["verdict_score"]),
                "created_at": float(r["created_at"]),
                "context": r["context"] or "",
            }
            for r in rows
        ]
    finally:
        conn.close()
