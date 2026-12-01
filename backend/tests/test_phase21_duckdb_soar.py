"""Comprehensive Test Suite for Phase 21 (Milestone v1.10 / Master Phase 14).

Covers:
1. Columnar Parquet conversion and DuckDB sandboxed query engine.
2. OCSF v1.1.0 and ECS v8.x telemetry schema normalizers.
3. Threat Intel Exporters: OASIS STIX 2.1, MISP 2.4, Mandiant OpenIOC 1.1 XML.
4. Cryptographically verifiable signed .openware case bundles with 100% round-trip fidelity.
5. SIEM & SOAR forwarder dispatcher with dry-run validation.
6. Analyst Field Notes CRUD and ReportLab Section 5 dossier integration.
"""

from __future__ import annotations

import json
import os
import shutil
import tarfile
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

from app.db.vault import ThreatVault
from app.integrations.soar_forwarders import forward_session_telemetry
from app.reporting.case_bundle import (
    build_case_bundle,
    import_case_bundle,
    verify_bundle_roundtrip,
    verify_case_bundle,
)
from app.reporting.misp_exporter import export_misp_event, export_misp_json
from app.reporting.openioc_exporter import export_openioc_xml
from app.reporting.pdf_generator import _render_dossier_html, generate_pdf_report
from app.reporting.stix_exporter import export_stix_bundle, export_stix_json
from app.telemetry.annotations import (
    AnalystNote,
    delete_note,
    load_notes,
    save_note,
    update_note,
)
from app.telemetry.duckdb_engine import (
    SQL_PRESETS,
    DuckDBAnalyticsEngine,
    export_session_to_parquet,
)
from app.telemetry.ecs_normalizer import events_to_ecs, events_to_ecs_ndjson
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry
from app.telemetry.ocsf_normalizer import events_to_ocsf, events_to_ocsf_ndjson


@pytest.fixture
def sample_telemetry() -> tuple[list[GuestEvent], list[NetworkSinkEntry], dict[str, Any]]:
    """Generates synthetic telemetry matching real sandbox structures."""
    events = [
        GuestEvent(
            session_id="sess_p21_test",
            seq=1,
            timestamp_ns=1731600000000000000,
            category="process",
            action="execve",
            actor=ActorInfo(pid=1001, ppid=1, exe="/bin/malware", cmdline="/bin/malware --daemon"),
            target=EventTarget(type="process", path="/bin/malware"),
            severity="malicious",
            tags=["spawn", "execution"],
        ),
        GuestEvent(
            session_id="sess_p21_test",
            seq=2,
            timestamp_ns=1731600000100000000,
            category="file",
            action="write",
            actor=ActorInfo(pid=1001, ppid=1, exe="/bin/malware"),
            target=EventTarget(type="file", path="/etc/cron.d/persist", details={"size": 128}),
            severity="suspicious",
            tags=["persistence"],
        ),
        GuestEvent(
            session_id="sess_p21_test",
            seq=3,
            timestamp_ns=1731600000200000000,
            category="network",
            action="connect",
            actor=ActorInfo(pid=1001, ppid=1, exe="/bin/malware"),
            target=EventTarget(type="socket", addr="192.168.100.2", port=8080, protocol="TCP"),
            severity="suspicious",
            tags=["c2", "egress"],
        ),
    ]

    sinks = [
        NetworkSinkEntry(
            id="sink_001",
            timestamp="2026-11-14T12:00:00Z",
            relative_sec=1.5,
            type="dns",
            request="A malware-c2.attacker.com",
            response="192.168.100.2",
            pid=1001,
            bytes=48,
            sni="malware-c2.attacker.com",
        ),
        NetworkSinkEntry(
            id="sink_002",
            timestamp="2026-11-14T12:00:01Z",
            relative_sec=2.5,
            type="http",
            request="http://192.168.100.2:8080/gate.php",
            method="POST",
            path="/gate.php",
            pid=1001,
            bytes=512,
            ja3="771,4865-4866-4867,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0",
            threat_score=85,
        ),
    ]

    verdict = {
        "verdict": "MALICIOUS",
        "score": 92,
        "confidence": 0.98,
        "summary": "Observed credential theft and persistent cron installation",
        "detectedSignatures": ["Persistence: Cron Job Modification", "Adversary C2 Connection"],
        "mitreTechniques": [
            {"id": "T1059.004", "name": "Unix Shell", "tactic": "Execution"},
            {"id": "T1053.003", "name": "Cron", "tactic": "Persistence"},
        ],
    }

    return events, sinks, verdict


# ---------------------------------------------------------------------------
# 1. DuckDB & Parquet Tests
# ---------------------------------------------------------------------------


def test_parquet_export_and_duckdb_execution(sample_telemetry: Any) -> None:
    events, sinks, _ = sample_telemetry
    with tempfile.TemporaryDirectory() as tmpdir:
        session_dir = Path(tmpdir)
        ev_pq, net_pq = export_session_to_parquet(session_dir, events, sinks)

        assert ev_pq.exists() and ev_pq.stat().st_size > 0
        assert net_pq.exists() and net_pq.stat().st_size > 0

        engine = DuckDBAnalyticsEngine(session_dir)

        # Basic count queries
        res_ev = engine.execute_query("SELECT count(*) as count FROM events;")
        assert res_ev["row_count"] == 1
        assert res_ev["rows"][0]["count"] == 3
        assert res_ev["execution_ms"] >= 0.0

        res_net = engine.execute_query("SELECT protocol, sum(bytes_sent + bytes_recv) as total_bytes FROM network_sinks GROUP BY protocol;")
        assert res_net["row_count"] >= 1

        # Test pre-built SQL presets
        for preset in SQL_PRESETS:
            res_p = engine.execute_query(preset["sql"])
            assert "columns" in res_p
            assert "rows" in res_p
            assert res_p["execution_ms"] < 200.0  # sub-second fast execution


def test_duckdb_sandbox_security_rules(sample_telemetry: Any) -> None:
    events, sinks, _ = sample_telemetry
    with tempfile.TemporaryDirectory() as tmpdir:
        session_dir = Path(tmpdir)
        export_session_to_parquet(session_dir, events, sinks)
        engine = DuckDBAnalyticsEngine(session_dir)

        forbidden_queries = [
            "DROP TABLE events;",
            "INSERT INTO events VALUES ('a', 'b');",
            "UPDATE events SET severity = 'clean';",
            "DELETE FROM events;",
            "COPY events TO '/tmp/leak.parquet';",
            "ATTACH 'mydb.duckdb';",
            "PRAGMA database_list;",
            "ALTER TABLE events ADD COLUMN leak TEXT;",
            "CREATE TABLE evil AS SELECT * FROM events;",
        ]

        for q in forbidden_queries:
            with pytest.raises(ValueError, match="Forbidden SQL operation|Prohibited statement type"):
                engine.execute_query(q)

        # Allowed read-only forms
        assert engine.execute_query("EXPLAIN SELECT * FROM events;")["row_count"] > 0
        assert engine.execute_query("DESCRIBE events;")["row_count"] == 14


# ---------------------------------------------------------------------------
# 2. OCSF and ECS Telemetry Schema Normalization Tests
# ---------------------------------------------------------------------------


def test_ocsf_normalization(sample_telemetry: Any) -> None:
    events, sinks, verdict = sample_telemetry

    records = events_to_ocsf(events, sinks, verdict)
    assert len(records) >= 6  # 1 security finding + 3 guest events + 2 sinks

    # Validate Security Finding (Class 2001)
    finding = next(r for r in records if r["class_uid"] == 2001)
    assert finding["category_uid"] == 2
    assert finding["risk_score"] == 92
    assert finding["metadata"]["version"] == "1.1.0"
    assert len(finding["attacks"]) == 2

    # Validate Process Activity (Class 1007)
    proc_ev = next(r for r in records if r["class_uid"] == 1007)
    assert proc_ev["category_uid"] == 1
    assert proc_ev["actor"]["process"]["pid"] == 1001

    # Validate DNS Activity (Class 4003)
    dns_ev = next(r for r in records if r["class_uid"] == 4003)
    assert dns_ev["category_uid"] == 4
    assert dns_ev["query"]["hostname"] == "malware-c2.attacker.com"

    # Test NDJSON streaming output
    ndjson = events_to_ocsf_ndjson(events, sinks, verdict)
    lines = ndjson.strip().split("\n")
    assert len(lines) == len(records)
    for l in lines:
        parsed = json.loads(l)
        assert "class_uid" in parsed


def test_ecs_normalization(sample_telemetry: Any) -> None:
    events, sinks, verdict = sample_telemetry

    records = events_to_ecs(events, sinks, verdict)
    assert len(records) >= 6

    # Validate threat alert
    alert = next(r for r in records if r["event"]["kind"] == "alert")
    assert alert["threat"]["framework"] == "MITRE ATT&CK"
    assert alert["ecs"]["version"] == "8.11.0"

    # Validate file operation
    file_ev = next(r for r in records if "file" in r.get("event", {}).get("category", []))
    assert file_ev["file"]["path"] == "/etc/cron.d/persist"

    # Test NDJSON streaming output
    ndjson = events_to_ecs_ndjson(events, sinks, verdict)
    lines = ndjson.strip().split("\n")
    assert len(lines) == len(records)
    for l in lines:
        parsed = json.loads(l)
        assert "@timestamp" in parsed
        assert "ecs" in parsed


# ---------------------------------------------------------------------------
# 3. Threat Intel Exporters (STIX 2.1, MISP 2.4, OpenIOC 1.1)
# ---------------------------------------------------------------------------


def test_stix_exporter(sample_telemetry: Any) -> None:
    _, _, verdict = sample_telemetry
    session_data = {
        "session_id": "sess_stix_test",
        "sample": {
            "name": "trojan.elf",
            "hashes": {"sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        },
        "verdict": verdict,
        "iocs": {
            "network": [
                {"type": "domain", "value": "malware-c2.attacker.com", "protocol": "DNS"},
                {"type": "ipv4", "value": "192.168.100.2", "protocol": "TCP"},
            ],
        },
    }

    bundle = export_stix_bundle(session_data)
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"

    obj_types = {obj["type"] for obj in bundle["objects"]}
    assert "identity" in obj_types
    assert "malware" in obj_types
    assert "indicator" in obj_types
    assert "attack-pattern" in obj_types
    assert "relationship" in obj_types
    assert "report" in obj_types

    json_str = export_stix_json(session_data)
    assert "malware-c2.attacker.com" in json_str


def test_misp_exporter(sample_telemetry: Any) -> None:
    _, _, verdict = sample_telemetry
    session_data = {
        "session_id": "sess_misp_test",
        "sample": {
            "name": "trojan.elf",
            "hashes": {"sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
            "size_bytes": 1024,
        },
        "verdict": verdict,
        "iocs": {
            "network": [{"type": "ipv4", "value": "192.168.100.2", "protocol": "TCP"}],
        },
    }

    event_payload = export_misp_event(session_data)
    event = event_payload["Event"]
    assert "uuid" in event
    assert event["threat_level_id"] in ("1", "2")  # High/Medium threat

    attr_values = [a["value"] for a in event["Attribute"]]
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in attr_values
    assert "192.168.100.2" in attr_values

    json_out = export_misp_json(session_data)
    assert "misp-galaxy:mitre-attack-pattern" in json_out


def test_openioc_exporter(sample_telemetry: Any) -> None:
    _, _, verdict = sample_telemetry
    session_data = {
        "session_id": "sess_openioc_test",
        "sample": {
            "name": "trojan.elf",
            "hashes": {"sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        },
        "verdict": verdict,
        "iocs": {
            "network": [
                {"type": "domain", "value": "malware-c2.attacker.com"},
                {"type": "ipv4", "value": "192.168.100.2"},
            ],
        },
    }

    xml_str = export_openioc_xml(session_data)
    root = ET.fromstring(xml_str)
    assert root.tag.endswith("ioc")
    assert "OpenWare IOC - trojan.elf" in xml_str
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in xml_str
    assert "malware-c2.attacker.com" in xml_str


# ---------------------------------------------------------------------------
# 4. Signed Case Bundle Engine Tests (.openware)
# ---------------------------------------------------------------------------


def test_case_bundle_roundtrip_integrity() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        session_dir = Path(tmpdir) / "sess_roundtrip_001"
        session_dir.mkdir(parents=True)

        # Write dummy session contents
        report_data = {
            "session_id": "sess_roundtrip_001",
            "sample": {"name": "sample.bin", "hashes": {"sha256": "aabbccdd" * 8}},
            "timeline": [],
            "network_sinks": [],
            "verdict": {"verdict": "CLEAN", "score": 0},
        }
        (session_dir / "report.json").write_text(json.dumps(report_data))
        (session_dir / "notes.json").write_text("[]")

        # Test bundle building
        bundle_path = build_case_bundle(session_dir, "sess_roundtrip_001", secret_key="test-key-123")
        assert bundle_path.exists()
        assert bundle_path.suffix == ".openware"

        # Verify integrity
        is_valid, manifest, errors = verify_case_bundle(bundle_path, secret_key="test-key-123")
        assert is_valid, f"Bundle validation failed: {errors}"
        assert manifest["session_id"] == "sess_roundtrip_001"
        assert "report.json" in manifest["files"]
        assert "events.parquet" in manifest["files"]

        # Test 100% roundtrip fidelity helper
        assert verify_bundle_roundtrip(session_dir, "sess_roundtrip_001", secret_key="test-key-123")

        # Test import into a fresh directory & vault
        vault_db = Path(tmpdir) / "vault.db"
        dest_dir = Path(tmpdir) / "imported_sessions"
        import_res = import_case_bundle(bundle_path, dest_dir, secret_key="test-key-123", vault_db_path=vault_db)
        assert import_res["success"] is True
        assert (dest_dir / "sess_roundtrip_001" / "report.json").exists()

        # Vault should have indexed the session
        vault = ThreatVault.get_instance(db_path=vault_db)
        entry = vault.get_entry("sess_roundtrip_001")
        assert entry is not None
        assert entry.session_id == "sess_roundtrip_001"


def test_case_bundle_tamper_detection() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        session_dir = Path(tmpdir) / "sess_tamper"
        session_dir.mkdir(parents=True)
        (session_dir / "report.json").write_text(json.dumps({"session_id": "sess_tamper"}))

        bundle_path = build_case_bundle(session_dir, "sess_tamper", secret_key="secret-key")

        # 1. Signature mismatch on wrong secret key
        is_valid, _, errors = verify_case_bundle(bundle_path, secret_key="wrong-key")
        assert is_valid is False
        assert any("Signature mismatch" in e for e in errors)

        # 2. Tampering with contents
        # Unpack, modify a file, and repack
        tamper_dir = Path(tmpdir) / "tamper_staging"
        with tarfile.open(bundle_path, "r:gz") as tar:
            try:
                tar.extractall(tamper_dir, filter="data")
            except TypeError:
                tar.extractall(tamper_dir)

        # Mutate report.json
        (tamper_dir / "report.json").write_text(json.dumps({"tampered": True}))

        tampered_bundle = Path(tmpdir) / "tampered.openware"
        with tarfile.open(tampered_bundle, "w:gz") as tar:
            for item in tamper_dir.iterdir():
                tar.add(item, arcname=item.name)

        is_valid_t, _, errors_t = verify_case_bundle(tampered_bundle, secret_key="secret-key")
        assert is_valid_t is False
        assert any("SHA-256 digest mismatch" in e for e in errors_t)


# ---------------------------------------------------------------------------
# 5. SIEM & SOAR Forwarders Dry-Run Tests
# ---------------------------------------------------------------------------


def test_soar_forwarders_dry_run(sample_telemetry: Any) -> None:
    events, sinks, verdict = sample_telemetry
    session_data = {
        "session_id": "sess_soar_test",
        "sample": {"name": "malware.bin", "hashes": {"sha256": "1234" * 16}},
        "timeline": [e.to_dict() for e in events],
        "network_sinks": [s.to_dict() for s in sinks],
        "verdict": verdict,
    }

    # Test Elasticsearch dry run
    es_res = forward_session_telemetry(
        session_data=session_data,
        target="elasticsearch",
        config={"endpoint": "https://es.local:9200", "api_key": "secret_key", "index_name": "openware-test"},
        dry_run=True,
    )
    assert es_res["success"] is True
    assert es_res["dry_run"] is True
    assert es_res["events_count"] >= 3
    assert "openware-test" in es_res["preview"]

    # Test Splunk HEC dry run
    splunk_res = forward_session_telemetry(
        session_data=session_data,
        target="splunk",
        config={"endpoint": "https://splunk.local:8088", "api_key": "hec-token-1234"},
        dry_run=True,
    )
    assert splunk_res["success"] is True
    assert "services/collector/event" in splunk_res["endpoint"]

    # Test Webhook with HMAC
    webhook_res = forward_session_telemetry(
        session_data=session_data,
        target="webhook",
        config={"endpoint": "https://webhook.site/test", "secret": "webhook-secret-key"},
        dry_run=True,
    )
    assert webhook_res["success"] is True
    assert "X-OpenWare-Signature" in webhook_res["headers"]

    # Invalid URL failure
    with pytest.raises(ValueError, match="Invalid URL"):
        forward_session_telemetry(
            session_data=session_data,
            target="thehive",
            config={"endpoint": "not-a-valid-url"},
            dry_run=True,
        )


# ---------------------------------------------------------------------------
# 6. Analyst Notes & Section 5 Dossier Tests
# ---------------------------------------------------------------------------


def test_analyst_notes_crud_and_pdf_dossier() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        session_dir = Path(tmpdir) / "sess_notes_test"
        session_dir.mkdir(parents=True)

        # 1. Create notes
        note1 = AnalystNote(
            id="note_001",
            session_id="sess_notes_test",
            created_at="2026-11-14T12:00:00Z",
            author="Lead Analyst",
            title="Adversary C2 Identified",
            content="Host communicated with known Cobalt Strike teamserver at 192.168.100.2",
            severity="critical",
            tags=["c2", "cobalt_strike"],
        )
        save_note(session_dir, note1)

        note2 = AnalystNote(
            id="note_002",
            session_id="sess_notes_test",
            created_at="2026-11-14T12:05:00Z",
            author="SOC Tier 2",
            title="Clean Cron Entry",
            content="Cron entry is standard logrotate backup",
            severity="info",
        )
        save_note(session_dir, note2)

        loaded = load_notes(session_dir, "sess_notes_test")
        assert len(loaded) == 2
        assert loaded[0].id == "note_001"

        # 2. Update note
        update_note(session_dir, "note_001", {"title": "Updated C2 Intel"})
        loaded_updated = load_notes(session_dir, "sess_notes_test")
        assert loaded_updated[0].title == "Updated C2 Intel"

        # 3. Delete note
        delete_note(session_dir, "note_002")
        assert len(load_notes(session_dir)) == 1

        # 4. Section 5 HTML and ReportLab PDF verification
        report_data = {
            "session_id": "sess_notes_test",
            "sample_name": "malware.bin",
            "verdict": {"verdict": "MALICIOUS", "score": 90},
            "timeline": [],
            "network_sinks": [],
            "notes": [n.to_dict() for n in load_notes(session_dir)],
        }

        # HTML Section 5 check
        html_out = _render_dossier_html(report_data)
        assert "Section 5: Analyst Field Notes &amp; Forensic Annotations" in html_out
        assert "Updated C2 Intel" in html_out
        assert "Lead Analyst" in html_out

        # PDF ReportLab generation check
        pdf_out = session_dir / "report.pdf"
        pdf_bytes = generate_pdf_report(report_data, output_path=pdf_out, force_regenerate=True)
        assert len(pdf_bytes) > 1000
        assert pdf_out.exists()
