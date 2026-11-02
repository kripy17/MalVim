"""Unit Tests for MalVim ATT&CK Scoring and Verdict Engine."""

import pytest
from app.analysis.static_pipeline import StaticAnalysisResult
from app.analysis.verdict import calculate_verdict
from app.telemetry.models import ActorInfo, GuestEvent, NetworkSinkEntry


def test_verdict_clean_baseline():
    """Verify benign session is classified as CLEAN with low score."""
    ev = GuestEvent(
        session_id="test_clean",
        relative_sec=0.5,
        category="process",
        action="execve",
        actor=ActorInfo(pid=10, exe="/bin/ls"),
        severity="clean",
    )

    verdict = calculate_verdict([ev])
    assert verdict.verdict == "CLEAN"
    assert verdict.score <= 20
    assert verdict.confidence >= 0.8


def test_verdict_suspicious_threshold():
    """Verify intermediate threat score triggers SUSPICIOUS verdict."""
    ev1 = GuestEvent(
        session_id="test_susp",
        relative_sec=1.0,
        category="process",
        action="execve",
        actor=ActorInfo(pid=100, exe="/bin/bash"),
        tags=["T1059.004"],
        severity="suspicious",
    )
    ev2 = GuestEvent(
        session_id="test_susp",
        relative_sec=2.0,
        category="file",
        action="chmod",
        tags=["T1222.002"],
        severity="suspicious",
    )

    verdict = calculate_verdict([ev1, ev2])
    assert verdict.verdict in ("SUSPICIOUS", "MALICIOUS")
    assert verdict.score >= 21
    technique_ids = [m["id"] for m in verdict.mitreTechniques]
    assert "T1059.004" in technique_ids or "T1059" in technique_ids
    assert "T1222.002" in technique_ids or "T1222" in technique_ids


def test_verdict_malicious_from_rat_config():
    """Verify RAT config extraction immediately forces MALICIOUS verdict and score >= 75."""
    static_res = StaticAnalysisResult(
        name="sample.exe",
        size_bytes=1024,
        hashes={"sha256": "abc", "md5": "def"},
        mime_type="application/octet-stream",
        architecture="Windows PE x86",
        extracted_configs=[{
            "family": "AsyncRAT",
            "c2_servers": ["c2.badactor.net:6606"],
            "mutex": "AsyncMutex_123",
            "encryption_key": "secretKey==",
        }],
        initial_risk="malicious",
    )

    verdict = calculate_verdict([], static_result=static_res)
    assert verdict.verdict == "MALICIOUS"
    assert verdict.score >= 75
    assert verdict.confidence >= 0.90
    assert verdict.extractedConfigs is not None
    assert verdict.extractedConfigs["family"] == "AsyncRAT"
    assert "c2.badactor.net:6606" in verdict.extractedConfigs["c2Servers"]
