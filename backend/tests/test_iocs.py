"""Unit and Integration Tests for Real-Time IOC Aggregator and Dropped Artifact Scanner."""

import io
import json
import tempfile
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.analysis.ioc import (
    FileIoc,
    IocBundle,
    MitreTechniqueIoc,
    NetworkIoc,
    extract_iocs_from_session,
    scan_dropped_artifact,
)
from app.hypervisor.models import SessionConfig
from app.hypervisor.session_manager import HypervisorSession, SessionManager
from app.main import app
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry


@pytest.fixture
def temp_ioc_env():
    """Create a temporary sandbox session manager environment."""
    with tempfile.TemporaryDirectory(prefix="malvim_test_ioc_") as tmpdir:
        tmp_path = Path(tmpdir)
        sessions_dir = tmp_path / "sessions"
        sessions_dir.mkdir(parents=True, exist_ok=True)

        base_img = tmp_path / "base_linux.qcow2"
        base_img.write_bytes(b"dummy_qcow2_header")

        manager = SessionManager(sessions_dir=sessions_dir)
        from app.api.sessions import set_manager
        set_manager(manager)

        yield tmp_path, base_img, manager


def test_scan_dropped_artifact():
    """Verify in-flight dropped artifact scanner detects architecture, hash, and threat."""
    # 1. Benign shell script
    script_bytes = b"#!/bin/sh\necho 'hello world'\n"
    art_script = scan_dropped_artifact("worker.sh", "/tmp/worker.sh", script_bytes)
    assert art_script.name == "worker.sh"
    assert art_script.path == "/tmp/worker.sh"
    assert len(art_script.sha256) == 64
    assert "Script" in art_script.architecture
    assert art_script.size_bytes == len(script_bytes)

    # 2. EICAR test payload triggering YARA rule
    eicar_bytes = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    art_eicar = scan_dropped_artifact("eicar.com", "/tmp/eicar.com", eicar_bytes)
    assert art_eicar.threat_verdict == "malicious"
    assert len(art_eicar.yara_rules) >= 1
    assert any("EICAR" in r for r in art_eicar.yara_rules)


def test_ioc_bundle_stix2_csv_txt_exports():
    """Verify STIX 2.1 JSON, CSV, and plain-text IOC export formats."""
    bundle = IocBundle(
        session_id="sess_test_123",
        network=[
            NetworkIoc(type="domain", value="evil-c2.com", protocol="DNS", first_seen=1.25),
            NetworkIoc(type="ipv4", value="192.168.100.2", protocol="HTTP", first_seen=2.40),
            NetworkIoc(type="url", value="http://192.168.100.2:8080/gate.php", protocol="HTTP", first_seen=2.45),
        ],
        files=[
            FileIoc(
                path="/tmp/xmrig_worker.sh",
                sha256="111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000",
                size=2048,
                yara_rules=["CryptoMiner_Generic"],
                threat="malicious",
            )
        ],
        mitre_techniques=[
            MitreTechniqueIoc(id="T1059.004", name="Unix Shell", tactic="Execution"),
            MitreTechniqueIoc(id="T1071.001", name="Web Protocols", tactic="Command and Control"),
        ],
    )

    # 1. STIX 2.1 Export
    stix = bundle.to_stix2()
    assert stix["type"] == "bundle"
    assert stix["spec_version"] == "2.1"
    assert "id" in stix
    objects = stix["objects"]
    assert len(objects) >= 5  # identity + 3 network + 1 file + 2 mitre

    types = [o["type"] for o in objects]
    assert "identity" in types
    assert "indicator" in types
    assert "attack-pattern" in types

    # Verify pattern formats
    patterns = [o.get("pattern", "") for o in objects if o["type"] == "indicator"]
    assert any("domain-name:value = 'evil-c2.com'" in p for p in patterns)
    assert any("ipv4-addr:value = '192.168.100.2'" in p for p in patterns)
    assert any("file:hashes.'SHA-256'" in p for p in patterns)

    # 2. CSV Export
    csv_text = bundle.to_csv()
    assert "category,type,value,threat,protocol,details" in csv_text
    assert "network,domain,evil-c2.com,suspicious,DNS" in csv_text
    assert "file,sha256,1111222233334444" in csv_text
    assert "mitre,technique,T1059.004" in csv_text

    # 3. TXT Export
    txt_text = bundle.to_txt()
    assert "evil-c2.com" in txt_text
    assert "192.168.100.2" in txt_text
    assert "111122223333444455556666777788889999aaaabbbbccccddddeeeeffff0000" in txt_text
    assert "T1059.004 - Unix Shell" in txt_text


@pytest.mark.asyncio
async def test_session_ioc_api_lifecycle(temp_ioc_env):
    """Verify GET /sessions/{id}/iocs and export endpoints."""
    tmpdir, base_img, manager = temp_ioc_env
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. 404 for nonexistent session
        r404 = await client.get("/api/v1/sessions/sess_nonexistent/iocs")
        assert r404.status_code == 404

        # 2. Spawn session
        files = {"file": ("malware_c2.sh", io.BytesIO(b"#!/bin/sh\ncurl http://evil-pool.net/gate"), "application/octet-stream")}
        det_resp = await client.post("/api/v1/sessions/detonate", files=files, data={"os_profile": "linux_alpine"})
        assert det_resp.status_code == 201
        sess_id = det_resp.json()["session_id"]
        session = manager.get_session(sess_id)
        assert session is not None

        # Inject simulated network sinks & file events
        session.network_sinks.append(
            NetworkSinkEntry(
                id="sink_1",
                timestamp="2026-11-02T19:00:00Z",
                relative_sec=1.1,
                type="dns",
                request="A evil-pool.net",
                response="192.168.100.2",
            )
        )
        session.network_sinks.append(
            NetworkSinkEntry(
                id="sink_2",
                timestamp="2026-11-02T19:00:01Z",
                relative_sec=1.5,
                type="http",
                request="http://192.168.100.2:8080/gate",
                response="HTTP 200 OK",
            )
        )

        # 3. Fetch IOCs bundle
        r_iocs = await client.get(f"/api/v1/sessions/{sess_id}/iocs")
        assert r_iocs.status_code == 200
        ioc_data = r_iocs.json()
        assert ioc_data["session_id"] == sess_id
        assert ioc_data["counts"]["total"] >= 2

        net_values = [n["value"] for n in ioc_data["network"]]
        assert "evil-pool.net" in net_values
        assert "http://192.168.100.2:8080/gate" in net_values

        # 4. Export STIX 2.1
        r_stix = await client.get(f"/api/v1/sessions/{sess_id}/iocs/export?format=stix2")
        assert r_stix.status_code == 200
        assert r_stix.headers["content-type"] == "application/json"
        assert "stix2.json" in r_stix.headers["content-disposition"]
        stix_body = r_stix.json()
        assert stix_body["spec_version"] == "2.1"
        assert stix_body["type"] == "bundle"

        # 5. Export CSV
        r_csv = await client.get(f"/api/v1/sessions/{sess_id}/iocs/export?format=csv")
        assert r_csv.status_code == 200
        assert "text/csv" in r_csv.headers["content-type"]
        assert "evil-pool.net" in r_csv.text

        # 6. Export TXT
        r_txt = await client.get(f"/api/v1/sessions/{sess_id}/iocs/export?format=txt")
        assert r_txt.status_code == 200
        assert "text/plain" in r_txt.headers["content-type"]
        assert "evil-pool.net" in r_txt.text

        # 7. Invalid export format -> 400
        r_bad = await client.get(f"/api/v1/sessions/{sess_id}/iocs/export?format=invalid_fmt")
        assert r_bad.status_code == 400
        assert "Invalid format" in r_bad.json()["detail"]

        await session.terminate()
