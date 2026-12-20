"""Wave 51 unit & API tests:
- Track 1: Analyst Notes Vault sync, survival after session_dir deletion, and auth attribution
- Track 2: Memory dump containment, /dumps/*.bin listing & T1/T2 diffing, non-synthetic honesty
- Track 3: Genuine yara-python compilation & Sigma YAML evaluation in BenignBenchmarkSuite & RuleSynthesizer
"""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.analysis.benign_benchmark import BenignBenchmarkSuite
from app.analysis.rule_synthesizer import BENIGN_CORPUS, RuleSynthesizer
from app.core.config import settings
from app.db.vault import ThreatVault, VaultEntry
from app.hypervisor.memory_dump import list_memory_dumps
from app.api.sessions import get_manager
from app.main import app


@pytest.fixture
def isolated_env(tmp_path: Path):
    """Isolate ThreatVault SQLite DB and SessionManager sessions_dir per test."""
    old_vault = ThreatVault._instance
    db_path = tmp_path / "vault_w51.db"
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir(parents=True, exist_ok=True)

    ThreatVault._instance = ThreatVault(db_path=db_path)
    manager = get_manager()
    old_sessions_dir = manager._sessions_dir
    old_cfg_sessions_dir = settings.SESSIONS_DIR
    manager._sessions_dir = sessions_dir
    object.__setattr__(settings, "SESSIONS_DIR", sessions_dir)

    try:
        yield ThreatVault._instance, manager, sessions_dir
    finally:
        manager._sessions_dir = old_sessions_dir
        object.__setattr__(settings, "SESSIONS_DIR", old_cfg_sessions_dir)
        ThreatVault._instance = old_vault


def _seed_vault_session(vault: ThreatVault, sessions_dir: Path, session_id: str, create_dir: bool = True) -> Path:
    s_dir = sessions_dir / session_id
    if create_dir:
        s_dir.mkdir(parents=True, exist_ok=True)
        (s_dir / "report.json").write_text(
            f'{{"session_id": "{session_id}", "sample": {{"name": "w51_drill.sh", "hashes": {{"sha256": "{"a"*64}"}}, "os_profile": "linux_alpine"}}, "verdict": {{"verdict": "MALICIOUS", "score": 90}}}}',
            encoding="utf-8",
        )
    entry = VaultEntry(
        session_id=session_id,
        created_at=time.time(),
        created_at_iso="2026-12-20T00:00:00+00:00",
        sample_name="w51_drill.sh",
        sample_sha256="a" * 64,
        sample_md5="b" * 32,
        sample_size=512,
        os_profile="linux_alpine",
        verdict_score=90,
        verdict_severity="MALICIOUS",
        verdict_confidence=0.95,
        detected_rat="",
        detected_signatures=["C2 Beacon"],
        mitre_techniques=["T1059.004", "T1071.001"],
        ioc_summary={"ips": ["198.51.100.88"], "domains": [], "urls": ["http://198.51.100.88:8080/gate.php"]},
        events_count=1,
        network_sinks_count=1,
        keyframes_count=0,
        full_bundle={
            "session_id": session_id,
            "sample_name": "w51_drill.sh",
            "os_profile": "linux_alpine",
            "events": [
                {
                    "id": "evt_1",
                    "timestamp": 1.0,
                    "relative_sec": 1.2,
                    "category": "process",
                    "action": "exec",
                    "severity": "malicious",
                    "actor": {"pid": 202, "ppid": 1, "exe": "/bin/sh", "cmdline": "/bin/sh /tmp/w51_drill.sh"},
                    "target": {"path": "/tmp/w51_drill.sh", "command_line": "/bin/sh /tmp/w51_drill.sh"},
                    "tags": ["sample_root"],
                }
            ],
            "network_sinks": [
                {"type": "http", "request": "http://198.51.100.88:8080/gate.php", "status": "intercepted", "relative_sec": 2.0}
            ],
            "dropped_artifacts": [],
            "notes": [],
        },
    )
    vault.archive_report_data(
        {
            "session_id": session_id,
            "sample": {"name": "w51_drill.sh", "hashes": {"sha256": "a" * 64, "md5": "b" * 32}, "size_bytes": 512, "os_profile": "linux_alpine"},
            "verdict": {"verdict": "MALICIOUS", "score": 90, "confidence": 0.95},
            "iocs": entry.ioc_summary,
            "timeline": entry.full_bundle["events"],
            "network_sinks": entry.full_bundle["network_sinks"],
            "events": entry.full_bundle["events"],
            "notes": [],
        }
    )
    # Persist rich events into full_bundle via sync_entry_notes / direct update
    with vault._connect() as conn:
        import json
        conn.execute(
            "UPDATE sessions SET full_bundle = ? WHERE session_id = ?",
            (json.dumps(entry.full_bundle), session_id),
        )
    return s_dir


def test_track1_notes_auth_attribution_and_vault_survival(isolated_env, monkeypatch):
    """Pinned notes attribute authenticated user_id and survive session_dir deletion via ThreatVault."""
    vault, _, sessions_dir = isolated_env
    sess_id = "sess_w51_notes"
    s_dir = _seed_vault_session(vault, sessions_dir, sess_id, create_dir=True)

    prev_auth_enabled = settings.AUTH_ENABLED
    prev_admin_key = settings.ADMIN_API_KEY
    prev_analyst_key = settings.ANALYST_API_KEY
    prev_bypass = os.environ.get("MALVIM_TEST_AUTH_BYPASS")

    object.__setattr__(settings, "AUTH_ENABLED", True)
    object.__setattr__(settings, "ADMIN_API_KEY", "w51-admin-key")
    object.__setattr__(settings, "ANALYST_API_KEY", "w51-analyst-key")
    monkeypatch.setenv("MALVIM_TEST_AUTH_BYPASS", "0")

    client = TestClient(app)

    try:
        # Unauthenticated note POST fails with 401
        r_unauth = client.post(
            f"/api/v1/sessions/{sess_id}/notes",
            json={"title": "Unauth", "content": "Should fail"},
        )
        assert r_unauth.status_code == 401

        # Authenticated analyst omitting author receives analyst_api_user attribution & timestamp anchor
        r_create = client.post(
            f"/api/v1/sessions/{sess_id}/notes",
            headers={"X-API-Key": "w51-analyst-key"},
            json={
                "title": "Pinned C2 Spike",
                "content": "Captured outbound beacon to 198.51.100.88:8080",
                "severity": "critical",
                "keyframe_sec": 4.2,
                "tags": ["c2", "pinned"],
            },
        )
        assert r_create.status_code == 200, r_create.text
        note = r_create.json()["note"]
        assert note["author"] == "analyst_api_user"
        assert note["timestamp_anchor"] == "T+4.2s"

        # Vault full_bundle now contains synced note
        vault_notes = vault.get_entry_notes(sess_id)
        assert len(vault_notes) == 1
        assert vault_notes[0]["title"] == "Pinned C2 Spike"

        # Remove on-disk session directory completely; notes must still load from ThreatVault
        shutil.rmtree(s_dir)
        assert not s_dir.exists()

        r_list = client.get(
            f"/api/v1/sessions/{sess_id}/notes",
            headers={"X-API-Key": "w51-analyst-key"},
        )
        assert r_list.status_code == 200, r_list.text
        data = r_list.json()
        assert data["count"] == 1
        assert data["notes"][0]["title"] == "Pinned C2 Spike"
        assert data["notes"][0]["author"] == "analyst_api_user"

        # Updating and deleting a vault-archived note after session_dir deletion succeeds cleanly
        r_upd = client.put(
            f"/api/v1/sessions/{sess_id}/notes/{note['id']}",
            headers={"X-API-Key": "w51-analyst-key"},
            json={"title": "Pinned C2 Spike (Updated)"},
        )
        assert r_upd.status_code == 200, r_upd.text
        assert vault.get_entry_notes(sess_id)[0]["title"] == "Pinned C2 Spike (Updated)"

        r_del = client.delete(
            f"/api/v1/sessions/{sess_id}/notes/{note['id']}",
            headers={"X-API-Key": "w51-analyst-key"},
        )
        assert r_del.status_code == 200, r_del.text
        assert vault.get_entry_notes(sess_id) == []
    finally:
        object.__setattr__(settings, "AUTH_ENABLED", prev_auth_enabled)
        object.__setattr__(settings, "ADMIN_API_KEY", prev_admin_key)
        object.__setattr__(settings, "ANALYST_API_KEY", prev_analyst_key)
        if prev_bypass is None:
            os.environ.pop("MALVIM_TEST_AUTH_BYPASS", None)
        else:
            os.environ["MALVIM_TEST_AUTH_BYPASS"] = prev_bypass


def test_track2_memory_containment_bin_diff_and_honest_capture(isolated_env):
    """Verify strict path containment, /dumps/*.bin listing/diffing, and zero silent mock fallback."""
    vault, _, sessions_dir = isolated_env
    sess_id = "sess_w51_mem"
    s_dir = _seed_vault_session(vault, sessions_dir, sess_id, create_dir=True)
    dumps_dir = s_dir / "dumps"
    mem_dir = s_dir / "memory"
    dumps_dir.mkdir(parents=True, exist_ok=True)
    mem_dir.mkdir(parents=True, exist_ok=True)

    # Create two real Linux /proc/<pid>/mem-style .bin dumps for T1 -> T2 unpacking diff
    t1_file = dumps_dir / "pid_333_0x400000.bin"
    t2_file = dumps_dir / "pid_333_0x400000_t2.bin"
    t1_file.write_bytes(b"\x7fELF" + (b"\x00" * (32 * 1024 - 4)))
    t2_file.write_bytes(b"\x7fELF" + os.urandom(32 * 1024 - 4))

    # Create an escaping symlink inside memory/ to test containment
    outside_secret = s_dir.parent / "host_secret.txt"
    outside_secret.write_text("SECRET_DO_NOT_READ", encoding="utf-8")
    escape_link = mem_dir / "escape.raw"
    escape_link.symlink_to(outside_secret)

    client = TestClient(app)

    # 1. list_memory_dumps + GET /memory/dumps includes dumps/*.bin with guest_proc_mem source
    listed = list_memory_dumps(s_dir)
    rel_paths = {d["relative_path"]: d["source"] for d in listed}
    assert rel_paths["dumps/pid_333_0x400000.bin"] == "guest_proc_mem"
    assert rel_paths["dumps/pid_333_0x400000_t2.bin"] == "guest_proc_mem"

    r_dumps = client.get(f"/api/v1/sessions/{sess_id}/memory/dumps")
    assert r_dumps.status_code == 200
    assert any(d["relative_path"] == "dumps/pid_333_0x400000.bin" for d in r_dumps.json())

    # 2. Temporal diff across two /proc/<pid>/mem .bin dumps detects entropy surge cleanly
    r_diff = client.post(
        f"/api/v1/sessions/{sess_id}/memory/diff",
        json={
            "dump_t1": "dumps/pid_333_0x400000.bin",
            "dump_t2": "dumps/pid_333_0x400000_t2.bin",
        },
    )
    assert r_diff.status_code == 200, r_diff.text
    diff_json = r_diff.json()
    assert diff_json["entropy_surges_count"] >= 1
    assert "UNPACKING" in diff_json["verdict_impact"]

    # 3. Path traversal, external absolute paths, and escaping symlinks are rejected (400/403)
    bad_refs = [
        "../../../etc/passwd",
        "/etc/passwd",
        "../vault_w51.db",
        "memory/escape.raw",
        "escape.raw",
    ]
    for bad in bad_refs:
        r_bad_diff = client.post(
            f"/api/v1/sessions/{sess_id}/memory/diff",
            json={"dump_t1": bad, "dump_t2": "dumps/pid_333_0x400000.bin"},
        )
        assert r_bad_diff.status_code in (400, 403), f"Expected 400/403 for {bad}, got {r_bad_diff.status_code}"

        r_bad_scan = client.post(
            f"/api/v1/sessions/{sess_id}/memory/scan",
            json={"filename": bad},
        )
        assert r_bad_scan.status_code in (400, 403), f"Expected 400/403 for {bad}, got {r_bad_scan.status_code}"

    # 4. Honest non-synthetic behavior on inactive session
    r_dump_honest = client.post(f"/api/v1/sessions/{sess_id}/memory/dump", json={"synthetic": False})
    assert r_dump_honest.status_code == 400

    empty_sess = "sess_w51_empty_mem"
    _seed_vault_session(vault, sessions_dir, empty_sess, create_dir=True)
    r_scan_empty = client.post(f"/api/v1/sessions/{empty_sess}/memory/scan", json={"synthetic": False})
    assert r_scan_empty.status_code == 404


def test_track3_genuine_yara_and_sigma_corpus_benchmarking(isolated_env):
    """RuleSynthesizer and BenignBenchmarkSuite compile real YARA and evaluate parsed Sigma YAML."""
    vault, _, sessions_dir = isolated_env
    sess_id = "sess_w51_rules"
    _seed_vault_session(vault, sessions_dir, sess_id, create_dir=True)

    synth = RuleSynthesizer()

    # 1. Invalid YARA syntax fails compilation -> is_validated=False & compile_error populated
    bad_yara = 'rule broken_yara { strings: $a = "oops condition: $a }'
    bad_res = synth.evaluate_rule_against_corpus(bad_yara, "yara")
    assert bad_res["compiled"] is False
    assert bad_res["is_validated"] is False
    assert bad_res["compile_error"]

    # 2. Overly broad YARA rule triggers on BENIGN_CORPUS entries -> fp_rate > 0.02, is_validated=False
    broad_yara = 'rule broad_windows { strings: $a = "windows" nocase condition: $a }'
    broad_res = synth.evaluate_rule_against_corpus(broad_yara, "yara")
    assert broad_res["compiled"] is True
    assert broad_res["matches"] >= 5
    assert broad_res["fp_rate"] > 0.02
    assert broad_res["is_validated"] is False

    # 3. Overly broad Sigma YAML triggers on BENIGN_CORPUS C:\\Windows\\ entries -> fp_rate > 0.02
    broad_sigma = """
title: Too Broad Windows Command
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: 'C:\\Windows\\'
  condition: selection
"""
    broad_sigma_res = synth.evaluate_rule_against_corpus(broad_sigma, "sigma")
    assert broad_sigma_res["compiled"] is True
    assert broad_sigma_res["matches"] >= 5
    assert broad_sigma_res["fp_rate"] > 0.02
    assert broad_sigma_res["is_validated"] is False

    # 4. BenignBenchmarkSuite evaluates real YARA & Sigma rules cleanly
    suite = BenignBenchmarkSuite()
    suite_pass = suite.run_benchmark()
    assert suite_pass.total_samples_evaluated == len(BENIGN_CORPUS)
    assert suite_pass.yara_rules_evaluated >= 1
    assert suite_pass.compiled_yara_rules >= 1
    assert suite_pass.sigma_rules_evaluated >= 1
    assert suite_pass.false_positive_rate < 0.02
    assert suite_pass.is_benchmark_passed is True

    # 5. Feeding broad YARA rule into BenignBenchmarkSuite fails benchmark
    suite_fail = suite.run_benchmark(
        extra_rules=[{"rule_type": "yara", "title": "BroadTest", "content": broad_yara}]
    )
    assert suite_fail.total_benign_matches >= 5
    assert suite_fail.false_positive_rate > 0.02
    assert suite_fail.is_benchmark_passed is False

    # 6. Live session endpoint POST /rules/benchmark
    client = TestClient(app)
    r_bench = client.post(f"/api/v1/sessions/{sess_id}/rules/benchmark", json={})
    assert r_bench.status_code == 200, r_bench.text
    b_data = r_bench.json()
    assert b_data["validation_summary"]["compiled_rules"] == len(b_data["rules"])
    assert b_data["benchmark_summary"]["compiled_rules"] == len(b_data["rules"])
    assert b_data["benign_suite"]["compiled_yara_rules"] >= 1
    assert b_data["benign_suite"]["is_benchmark_passed"] is True
