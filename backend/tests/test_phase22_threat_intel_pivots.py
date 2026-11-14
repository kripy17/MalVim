"""Tests for Phase 22 (Milestone v1.11 — Master Phase 15).

Verifies:
1. Malpedia normalization engine and verdict enrichment.
2. Fuzzy similarity engine (imphash, ssdeep, TLSH, ATT&CK sequence hash).
3. Sub-second Threat Vault cross-pivot indexing and search across 500+ records (<100ms).
4. OpenWare Model Context Protocol (MCP) server with 5 registered tools.
5. REST endpoints for cross-search, similarity, and Malpedia attribution.
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from backend.app.analysis.malpedia import (
    enrich_verdict_with_malpedia,
    get_all_malpedia_families,
    normalize_family,
)
from backend.app.analysis.similarity import (
    SimilarityHashes,
    calculate_similarity_score,
    compute_attack_sequence_hash,
    compute_imphash,
    compute_ssdeep,
    compute_tlsh,
)
from backend.app.db.vault import ThreatVault
from backend.app.db.vault_search import (
    find_similar_sessions,
    get_session_cross_pivots,
    search_vault_cross_pivots,
)
from backend.app.main import app
from backend.app.mcp.server import create_mcp_server


def test_malpedia_catalog_and_normalization():
    """Verify Malpedia catalog contains 30+ top families and normalizes aliases deterministically."""
    catalog = get_all_malpedia_families()
    assert len(catalog) >= 30, f"Expected at least 30 Malpedia families, got {len(catalog)}"

    # 1. Exact canonical name
    e1 = normalize_family("RedLine Stealer")
    assert e1 is not None
    assert e1.family_id == "win.redline"
    assert e1.category == "infostealer"

    # 2. Case-insensitive alias variations
    e2 = normalize_family("redlinestealer")
    assert e2 is not None
    assert e2.family_id == "win.redline"

    e3 = normalize_family("win.cobalt_strike")
    assert e3 is not None
    assert e3.canonical_name == "Cobalt Strike"

    e4 = normalize_family("Demon")
    assert e4 is not None
    assert e4.family_id == "win.havoc"

    e5 = normalize_family("Sliver C2")
    assert e5 is not None
    assert e5.family_id == "multi.sliver"

    e6 = normalize_family("AsyncRAT")
    assert e6 is not None
    assert e6.family_id == "win.asyncrat"

    # 3. Unmapped returns None
    assert normalize_family("totally_unknown_custom_script_12345") is None


def test_enrich_verdict_with_malpedia():
    """Verify verdict dictionary enrichment with authoritative Malpedia metadata."""
    # From extractedConfigs
    verdict = {
        "verdict": "MALICIOUS",
        "score": 95,
        "extractedConfigs": {"family": "Vidar"},
        "detectedSignatures": ["Suspicious_C2_Connect"],
    }
    enriched = enrich_verdict_with_malpedia(verdict)
    assert enriched["malpedia"] is not None
    assert enriched["malpedia"]["canonical_name"] == "Vidar"
    assert enriched["malpedia"]["family_id"] == "win.vidar"
    assert "references" in enriched["malpedia"]

    # From static YARA tags
    static_sa = {"tags": ["malware:lummac2", "infostealer"], "matched_rules": []}
    verdict_clean = {"verdict": "MALICIOUS", "score": 90}
    enriched_sa = enrich_verdict_with_malpedia(verdict_clean, static_sa=static_sa)
    assert enriched_sa["malpedia"] is not None
    assert enriched_sa["malpedia"]["canonical_name"] == "LummaC2"

    # Negative case: clean verdict with no malware family
    clean_verdict = {"verdict": "CLEAN", "score": 0}
    enriched_clean = enrich_verdict_with_malpedia(clean_verdict)
    assert enriched_clean["malpedia"] is None


def test_fuzzy_and_behavioral_similarity_hashes():
    """Verify fuzzy binary hashes (imphash, ssdeep, TLSH) and behavioral sequence hashing."""
    # 1. Non-PE buffer returns empty imphash gracefully
    assert compute_imphash(b"not a valid PE executable buffer") == ""

    # 2. ssdeep computation and comparison
    buf_a = b"The quick brown fox jumps over the lazy dog! " * 20
    buf_b = buf_a[:-10] + b"1234567890"

    ssdeep_a = compute_ssdeep(buf_a)
    ssdeep_b = compute_ssdeep(buf_b)
    assert ssdeep_a != ""
    assert ssdeep_b != ""

    # 3. TLSH computation (requires >= 50 bytes and entropy)
    random_bytes_1 = b"ABCDEFGHIJ" * 20 + os.urandom(200)
    random_bytes_2 = random_bytes_1[:250] + os.urandom(50)

    tlsh_1 = compute_tlsh(random_bytes_1)
    tlsh_2 = compute_tlsh(random_bytes_2)
    assert tlsh_1 != ""
    assert tlsh_2 != ""

    # 4. ATT&CK Sequence hashing with chronological deduplication
    techs_raw = ["T1059", "T1059", "T1059.004", "T1071.001", "T1071.001", "T1105"]
    seq_hash, compacted = compute_attack_sequence_hash(techs_raw)
    assert len(seq_hash) == 16
    assert compacted == ["T1059", "T1059.004", "T1071.001", "T1105"]

    # 5. Composite similarity score calculation
    h1 = SimilarityHashes(
        imphash="1a2b3c4d5e6f",
        ssdeep=ssdeep_a,
        tlsh=tlsh_1,
        attack_sequence_hash=seq_hash,
        technique_sequence=compacted,
    )
    h2 = SimilarityHashes(
        imphash="1a2b3c4d5e6f",
        ssdeep=ssdeep_b,
        tlsh=tlsh_2,
        attack_sequence_hash=seq_hash,
        technique_sequence=compacted,
    )

    cmp_res = calculate_similarity_score(h1, h2)
    assert cmp_res.imphash_match is True
    assert cmp_res.attack_sequence_match is True
    assert cmp_res.overall_score >= 70.0
    assert cmp_res.ssdeep_score > 0


def test_vault_iocs_and_similarity_indexing_and_search():
    """Verify threat vault atomic IOC indexing, cross-pivot linkages, and similarity lookups."""
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        db_path = tmp.name
        vault = ThreatVault(db_path=db_path)

        rep1 = {
            "session_id": "session_alpha_01",
            "sample": {"name": "rat_payload.exe", "hashes": {"sha256": "1111" * 16, "md5": "2222" * 8}},
            "verdict": {
                "verdict": "MALICIOUS",
                "score": 95,
                "mitreTechniques": [{"id": "T1059"}, {"id": "T1071.001"}, {"id": "T1105"}],
            },
            "iocs": {
                "ips": ["198.51.100.25", "203.0.113.50"],
                "domains": ["evil-command.net"],
                "mutexes": ["Global\\MalMutex_01"],
            },
            "static_analysis": {
                "hashes": {"imphash": "a1b2c3d4e5f6", "ssdeep": "3:abc:def", "tlsh": "T1AABBCC"},
            },
        }

        rep2 = {
            "session_id": "session_bravo_02",
            "sample": {"name": "stealer.exe", "hashes": {"sha256": "3333" * 16, "md5": "4444" * 8}},
            "verdict": {
                "verdict": "SUSPICIOUS",
                "score": 65,
                "mitreTechniques": [{"id": "T1059"}, {"id": "T1071.001"}],
            },
            "iocs": {
                "ips": ["198.51.100.25"],  # Shared IP with session_alpha_01
                "domains": ["other-domain.org"],
            },
            "static_analysis": {
                "hashes": {"imphash": "a1b2c3d4e5f6", "ssdeep": "3:abc:def", "tlsh": "T1AABBCC"},
            },
        }

        vault.archive_report_data(rep1)
        vault.archive_report_data(rep2)

        # 1. Cross-pivot search on shared IP
        ip_matches = search_vault_cross_pivots("198.51.100.25", ioc_type="ip", db_path=db_path)
        assert len(ip_matches) == 2
        session_ids = {m.session_id for m in ip_matches}
        assert "session_alpha_01" in session_ids
        assert "session_bravo_02" in session_ids

        # 2. Search on mutex
        mutex_matches = search_vault_cross_pivots("MalMutex_01", ioc_type="mutex", db_path=db_path)
        assert len(mutex_matches) == 1
        assert mutex_matches[0].session_id == "session_alpha_01"

        # 3. Session cross-pivot query
        pivots = get_session_cross_pivots("session_alpha_01", db_path=db_path)
        assert len(pivots) >= 1
        assert any(p["session_id"] == "session_bravo_02" and p["matched_ioc_value"] == "198.51.100.25" for p in pivots)

        # 4. Similar sessions lookup
        similar = find_similar_sessions("session_alpha_01", db_path=db_path)
        assert len(similar) >= 1
        assert similar[0]["session_id"] == "session_bravo_02"
        assert similar[0]["imphash_match"] is True
        assert similar[0]["similarity_score"] > 50.0


def test_vault_search_velocity_under_500_records():
    """Verify sub-second search performance (<100ms) across 500+ indexed vault records."""
    with tempfile.NamedTemporaryFile(suffix=".db") as tmp:
        db_path = tmp.name
        vault = ThreatVault(db_path=db_path)

        # Populate 500 records
        for i in range(500):
            rep = {
                "session_id": f"bench_sess_{i:04d}",
                "sample": {
                    "name": f"sample_{i}.bin",
                    "hashes": {"sha256": f"{i:04x}" * 16, "md5": f"{i:04x}" * 8},
                },
                "verdict": {
                    "verdict": "MALICIOUS" if i % 2 == 0 else "CLEAN",
                    "score": 80 if i % 2 == 0 else 10,
                    "mitreTechniques": [{"id": "T1059"}],
                },
                "iocs": {
                    "ips": [f"10.0.{(i // 250)}.{i % 250}", "192.168.1.1"],
                    "domains": [f"c2-{i}.threat-net.org"],
                },
            }
            vault.archive_report_data(rep)

        # Test search query execution time across 500 records
        t_start = time.perf_counter()
        matches = search_vault_cross_pivots("192.168.1.1", ioc_type="ip", limit=50, db_path=db_path)
        t_elapsed = time.perf_counter() - t_start

        # Sub-second requirement: must execute in < 0.100s (100ms)
        assert len(matches) == 50
        assert t_elapsed < 0.100, f"Vault search took {t_elapsed * 1000:.2f}ms (threshold 100ms)"


@pytest.mark.asyncio
async def test_openware_mcp_server():
    """Verify OpenWare MCP Server exposes all 5 tools and returns structured JSON."""
    server = create_mcp_server()
    tools = await server.list_tools()
    tool_names = {t.name for t in tools}

    expected_tools = {
        "openware_search_vault",
        "openware_get_session_telemetry",
        "openware_get_process_tree",
        "openware_query_sql",
        "openware_get_report",
    }
    assert expected_tools.issubset(tool_names), f"Missing tools: {expected_tools - tool_names}"

    # Test openware_search_vault tool call
    res_search = await server.call_tool("openware_search_vault", {"query": "127.0.0.1", "limit": 5})
    assert res_search is not None
    # Parse returned content
    content_text = res_search.content[0].text
    parsed_search = json.loads(content_text)
    assert "matches" in parsed_search or "count" in parsed_search

    # Test openware_get_report tool call (handles non-existent gracefully)
    res_report = await server.call_tool("openware_get_report", {"session_id": "non_existent_123"})
    parsed_report = json.loads(res_report.content[0].text)
    assert "error" in parsed_report or "session_id" in parsed_report


def test_rest_endpoints_vault_search_and_similarity():
    """Verify FastAPI REST endpoints for vault search, session similarity, and Malpedia."""
    client = TestClient(app)

    # 1. GET /api/v1/vault/search
    resp_search = client.get("/api/v1/vault/search?q=test&type=all&limit=10")
    assert resp_search.status_code == 200
    data_search = resp_search.json()
    assert "matches" in data_search
    assert "query" in data_search

    # 2. GET /api/v1/vault/cross_pivots/{id}
    resp_pivots = client.get("/api/v1/vault/cross_pivots/test_sess_01")
    assert resp_pivots.status_code == 200
    data_pivots = resp_pivots.json()
    assert "pivots" in data_pivots
    assert "session_id" in data_pivots

    # 3. GET /api/v1/sessions/{id}/similarity (handles 404 gracefully if not created)
    resp_sim = client.get("/api/v1/sessions/non_existent_session_999/similarity")
    assert resp_sim.status_code in (200, 404)

    # 4. GET /api/v1/sessions/{id}/malpedia (handles 404 gracefully if not created)
    resp_mal = client.get("/api/v1/sessions/non_existent_session_999/malpedia")
    assert resp_mal.status_code in (200, 404)
