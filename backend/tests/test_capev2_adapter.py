"""Unit Tests for Clean-Room CAPEv2 Windows Engine Adapter."""

import pytest
from app.adapters.capev2 import CapeV2Adapter, CapeV2Config
from app.analysis.verdict import VerdictSummary
from app.telemetry.models import GuestEvent, NetworkSinkEntry


@pytest.mark.asyncio
async def test_capev2_adapter_mock_lifecycle():
    """Verify mock submission, status polling, report retrieval, and normalization."""
    adapter = CapeV2Adapter(config=CapeV2Config(mock_mode=True))

    # 1. Submission
    dummy_pe = b"MZ\x90\x00" + b"\x00" * 1024
    task_id = await adapter.submit_sample(dummy_pe, filename="trojan.exe")
    assert task_id.startswith("mock_cape_")

    # 2. Status polling
    status = await adapter.get_status(task_id)
    assert status == "completed"

    # 3. Report retrieval
    raw_report = await adapter.get_report(task_id)
    assert "behavior" in raw_report
    assert "network" in raw_report
    assert len(raw_report["behavior"]["processes"]) >= 3

    # 4. Normalization to MalVim models
    session_id = "sess_win_test"
    events, sinks, verdict = adapter.normalize_to_malvim(raw_report, session_id=session_id)

    assert len(events) >= 5
    assert len(sinks) >= 2
    assert isinstance(verdict, VerdictSummary)

    # Check Windows processes mapped
    process_exes = [e.actor.exe for e in events if e.category == "process"]
    assert any("powershell" in exe.lower() for exe in process_exes)
    assert any("invoice_dropper" in exe.lower() for exe in process_exes)

    # Check network sinks mapped
    sink_types = {s.type for s in sinks}
    assert "dns" in sink_types
    assert "http" in sink_types

    # Check verdict and ATT&CK mapping
    assert verdict.verdict == "MALICIOUS"
    assert verdict.score >= 60
    mitre_ids = [m["id"] for m in verdict.mitreTechniques]
    assert any("T1059" in tid for tid in mitre_ids)
    assert any("T1071" in tid for tid in mitre_ids)


@pytest.mark.asyncio
async def test_capev2_adapter_offline_resilience():
    """Verify adapter falls back to mock report gracefully when external endpoint unreachable."""
    adapter = CapeV2Adapter(config=CapeV2Config(base_url="http://127.0.0.1:59999", mock_mode=False))

    task_id = await adapter.submit_sample(b"test_payload", filename="bad.exe")
    assert task_id.startswith("mock_cape_")

    status = await adapter.get_status(task_id)
    assert status == "completed"

    report = await adapter.get_report(task_id)
    assert "behavior" in report
