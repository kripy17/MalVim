"""Unit Tests for Suricata-Style Network IDS (Intrusion Detection System) Engine."""

import time
from app.analysis.verdict import calculate_verdict
from app.network.ids_engine import NetworkIdsEngine, get_ids_engine
from app.telemetry.models import NetworkSinkEntry


def test_ids_engine_singleton_and_rule_count():
    """Verify engine loads at least 15 curated high-fidelity Suricata rules."""
    engine = get_ids_engine()
    assert isinstance(engine, NetworkIdsEngine)
    assert len(engine.rules) >= 15


def test_ids_crypto_mining_stratum_pool_dns():
    """Verify SID 2024001 triggers on Monero/XMRig mining pool DNS resolution."""
    engine = get_ids_engine()
    sink = NetworkSinkEntry(
        id="sink_dns_1",
        timestamp="12:00:00",
        type="dns",
        request="pool.supportxmr.com",
        response="192.168.100.2",
    )
    alerts = engine.inspect_flow(sink)
    assert len(alerts) >= 1
    assert any(a.sid == 2024001 for a in alerts)
    alert = next(a for a in alerts if a.sid == 2024001)
    assert alert.category == "crypto_mining"
    assert alert.mitre_technique == "T1496"
    assert alert.severity == "high"


def test_ids_stratum_mining_protocol_rpc():
    """Verify SID 2024002 triggers on Stratum protocol JSON-RPC login/auth."""
    engine = get_ids_engine()
    sink = NetworkSinkEntry(
        id="sink_stratum_1",
        timestamp="12:00:01",
        type="http",
        request='{"id": 1, "method": "login", "params": {"login": "48edfHuGmR...","pass": "x"}}',
        response="HTTP/1.1 200 OK",
    )
    alerts = engine.inspect_flow(sink)
    assert any(a.sid == 2024002 for a in alerts)
    alert = next(a for a in alerts if a.sid == 2024002)
    assert alert.severity == "critical"
    assert alert.mitre_technique == "T1496"


def test_ids_stealer_c2_gate_post():
    """Verify SID 2024003 triggers on HTTP POST to stealer gate endpoint."""
    engine = get_ids_engine()
    sink = NetworkSinkEntry(
        id="sink_gate_1",
        timestamp="12:00:02",
        type="http",
        request="POST /gate.php HTTP/1.1",
        response="HTTP/1.1 200 OK",
    )
    alerts = engine.inspect_flow(sink)
    assert any(a.sid == 2024003 for a in alerts)
    alert = next(a for a in alerts if a.sid == 2024003)
    assert alert.category == "command_and_control"
    assert alert.severity == "critical"


def test_ids_phishing_credential_post():
    """Verify SID 2024008 triggers on HTTP POST transmitting cleartext passwords."""
    engine = get_ids_engine()
    sink = NetworkSinkEntry(
        id="sink_phish_1",
        timestamp="12:00:03",
        type="http",
        request="POST /login.php username=victim@corp.com&password=SecretP@ssword123",
        response="HTTP/1.1 302 Found",
    )
    alerts = engine.inspect_flow(sink)
    assert any(a.sid == 2024008 for a in alerts)
    alert = next(a for a in alerts if a.sid == 2024008)
    assert alert.category == "credential_access"
    assert alert.mitre_technique == "T1056.003"


def test_ids_system_passwd_data_exfiltration():
    """Verify SID 2024009 triggers when sensitive /etc/passwd excerpt is transmitted."""
    engine = get_ids_engine()
    sink = NetworkSinkEntry(
        id="sink_exfil_1",
        timestamp="12:00:04",
        type="http",
        request="POST /collect.php data=root:x:0:0:root:/root:/bin/sh",
        response="HTTP/1.1 200 OK",
    )
    alerts = engine.inspect_flow(sink)
    assert any(a.sid == 2024009 for a in alerts)
    alert = next(a for a in alerts if a.sid == 2024009)
    assert alert.severity == "critical"
    assert alert.mitre_technique == "T1003.008"


def test_ids_cobalt_strike_beacon_uris():
    """Verify SIDs 2024005 and 2024006 trigger on default C2 heartbeat and malleable profiles."""
    engine = get_ids_engine()
    sink_cs = NetworkSinkEntry(
        id="sink_cs_1",
        timestamp="12:00:05",
        type="http",
        request="GET /activity HTTP/1.1",
        response="HTTP/1.1 200 OK",
    )
    alerts = engine.inspect_flow(sink_cs)
    assert any(a.sid == 2024006 for a in alerts)

    sink_beacon = NetworkSinkEntry(
        id="sink_bc_1",
        timestamp="12:00:06",
        type="http",
        request="GET /is-ready HTTP/1.1",
        response="HTTP/1.1 200 OK",
    )
    alerts_bc = engine.inspect_flow(sink_beacon)
    assert any(a.sid == 2024005 for a in alerts_bc)


def test_ids_secondary_executable_download():
    """Verify SID 2024014 triggers on direct executable or script downloads."""
    engine = get_ids_engine()
    sink = NetworkSinkEntry(
        id="sink_dl_1",
        timestamp="12:00:07",
        type="http",
        request="GET /payloads/evil_backdoor.sh HTTP/1.1",
        response="HTTP/1.1 200 OK",
    )
    alerts = engine.inspect_flow(sink)
    assert any(a.sid == 2024014 for a in alerts)
    alert = next(a for a in alerts if a.sid == 2024014)
    assert alert.category == "delivery"
    assert alert.mitre_technique == "T1105"


def test_ids_engine_performance_benchmark():
    """Verify signature evaluation executes in under 1ms per flow for 1000 simulated flows."""
    engine = get_ids_engine()
    flows = [
        NetworkSinkEntry(
            id=f"perf_{i}",
            timestamp="12:00:00",
            type="http",
            request=f"GET /content/page_{i}.html User-Agent: Mozilla/5.0",
            response="HTTP/1.1 200 OK",
        )
        for i in range(1000)
    ]

    t0 = time.perf_counter()
    for f in flows:
        engine.inspect_flow(f)
    elapsed_ms = (time.perf_counter() - t0) * 1000

    avg_ms = elapsed_ms / len(flows)
    assert avg_ms < 0.1, f"Expected <0.1ms per flow, got {avg_ms:.4f}ms"


def test_calculate_verdict_elevates_with_ids_alerts():
    """Verify calculate_verdict incorporates IDS alerts, elevating score and MITRE techniques."""
    sink = NetworkSinkEntry(
        id="sink_test_verdict",
        timestamp="12:00:00",
        type="http",
        request="POST /gate.php HTTP/1.1",
        response="HTTP/1.1 200 OK",
        status="sinked",
    )

    verdict = calculate_verdict(events=[], network_sinks=[sink])
    assert verdict.verdict in ("SUSPICIOUS", "MALICIOUS")
    assert verdict.score >= 40
    assert any("ET MALWARE Generic Stealer" in sig for sig in verdict.detectedSignatures)
    assert any(tech["id"] == "T1071.001" for tech in verdict.mitreTechniques)
