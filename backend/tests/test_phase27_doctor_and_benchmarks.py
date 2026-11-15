"""Phase 27 (Milestone v2.4) System Diagnostics, Benign Benchmark & OCR Timeout Tests.

Verifies:
1. openware doctor: DiagnosticCheck, DoctorReport, KVM/QEMU/storage/network checks, and ANSI console printing.
2. REST API GET /api/v1/system/doctor returns valid health report.
3. Benign corpus benchmark: evaluates 50+ enterprise process commands and asserts false positive rate < 2.0%.
4. KeyframeOcrEngine: verifies timeout_sec default is 10.0s to eliminate test flakes.
"""

from __future__ import annotations

import inspect
import pytest
from httpx import AsyncClient, ASGITransport
from PIL import Image

from app.analysis.benign_benchmark import (
    BenignBenchmarkResult,
    BenignBenchmarkSuite,
    run_benign_benchmark,
)
from app.analysis.ocr_engine import KeyframeOcrEngine
from app.cli.doctor import (
    DiagnosticCheck,
    DoctorReport,
    check_port_open,
    print_doctor_report,
    run_doctor_checks,
)
from app.main import app


# ---------------------------------------------------------------------------
# 1. OCR Engine Timeout Flake Fix Verification
# ---------------------------------------------------------------------------

def test_ocr_engine_timeout_parameter_is_ten_seconds():
    """Verify default timeout_sec in ocr_image and ocr_image_sync has been increased to 10.0s."""
    sig_async = inspect.signature(KeyframeOcrEngine.ocr_image)
    assert sig_async.parameters["timeout_sec"].default == 10.0

    sig_sync = inspect.signature(KeyframeOcrEngine.ocr_image_sync)
    assert sig_sync.parameters["timeout_sec"].default == 10.0


@pytest.mark.asyncio
async def test_ocr_engine_runs_cleanly(tmp_path):
    """Verify OCR engine executes cleanly on sample image without timeout."""
    img_path = tmp_path / "test_ocr_sample.png"
    img = Image.new("RGB", (200, 60), color="white")
    img.save(img_path)

    # Should finish without timing out or raising
    text = await KeyframeOcrEngine.ocr_image(img_path, timeout_sec=10.0)
    assert isinstance(text, str)


# ---------------------------------------------------------------------------
# 2. openware doctor System Self-Diagnostic Tests
# ---------------------------------------------------------------------------

def test_run_doctor_checks_structure():
    """Verify run_doctor_checks audits all critical system categories and returns valid aggregates."""
    report = run_doctor_checks()

    assert isinstance(report, DoctorReport)
    assert report.overall_status in ("healthy", "degraded", "failing")
    assert report.total_checks >= 6
    assert report.passed_checks + report.warnings_count + report.errors_count == report.total_checks
    assert isinstance(report.checks, list)

    categories = {c.category for c in report.checks}
    assert "hypervisor" in categories
    assert "storage" in categories
    assert "dependencies" in categories
    assert "network" in categories

    for c in report.checks:
        assert isinstance(c, DiagnosticCheck)
        assert c.status in ("ok", "warning", "error")
        assert len(c.name) > 0
        assert len(c.message) > 0


def test_doctor_report_serialization():
    """Verify DoctorReport.to_dict() produces valid JSON-serializable dictionary."""
    report = run_doctor_checks()
    data = report.to_dict()

    assert "overall_status" in data
    assert "kvm_available" in data
    assert "qemu_version" in data
    assert "free_disk_gb" in data
    assert "checks" in data
    assert isinstance(data["checks"], list)
    assert len(data["checks"]) == report.total_checks


def test_doctor_console_printer(capsys):
    """Verify print_doctor_report formats ANSI output cleanly."""
    report = run_doctor_checks()
    print_doctor_report(report)
    captured = capsys.readouterr()

    assert "OPENWARE SYSTEM SELF-DIAGNOSTIC REPORT" in captured.out
    assert "Overall Status:" in captured.out
    assert "QEMU Version:" in captured.out


def test_check_port_open():
    """Verify check_port_open returns boolean without exceptions."""
    assert isinstance(check_port_open(8000), bool)
    assert isinstance(check_port_open(59999), bool)


# ---------------------------------------------------------------------------
# 3. REST API GET /api/v1/system/doctor Endpoint Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_api_system_doctor_endpoint():
    """Verify GET /api/v1/system/doctor returns HTTP 200 and structured report."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        resp = await ac.get("/api/v1/system/doctor")
        assert resp.status_code == 200
        data = resp.json()

        assert "overall_status" in data
        assert "checks" in data
        assert isinstance(data["checks"], list)
        assert data["total_checks"] >= 6
        assert "kvm_available" in data
        assert "qemu_version" in data


# ---------------------------------------------------------------------------
# 4. Benign Corpus Validation Suite (<2% False Positive Rate)
# ---------------------------------------------------------------------------

def test_benign_benchmark_suite_execution():
    """Verify benign benchmark evaluates 50+ process commands and achieves <2.0% false positive rate."""
    result = run_benign_benchmark()

    assert isinstance(result, BenignBenchmarkResult)
    assert result.total_samples_evaluated >= 50
    assert result.false_positive_rate < 0.02  # Strict < 2.0% requirement
    assert result.is_benchmark_passed is True
    assert "capa_static" in result.evaluated_engines
    assert "yara_rules" in result.evaluated_engines
    assert "sigma_synthesizer" in result.evaluated_engines


def test_benign_benchmark_custom_corpus():
    """Verify custom benign corpus filtering."""
    custom_corpus = [
        {"image": "ls", "cmdline": "ls -la /home"},
        {"image": "cat", "cmdline": "cat /etc/os-release"},
        {"image": "grep", "cmdline": "grep -rn 'root' /etc/passwd"},
    ]
    suite = BenignBenchmarkSuite(corpus=custom_corpus)
    res = suite.run_benchmark()

    assert res.total_samples_evaluated == 3
    assert res.total_benign_matches == 0
    assert res.false_positive_rate == 0.0
    assert res.is_benchmark_passed is True
