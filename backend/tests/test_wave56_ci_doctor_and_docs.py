"""Wave 56 tests: CI/Container poppler-utils parity, doctor forensic module coverage, .env.example sync, and PDF fallback."""

from __future__ import annotations

import shutil
from pathlib import Path

from app.cli.doctor import run_doctor_checks
from app.reporting.pdf_generator import _generate_reportlab_pdf
from tests import test_wave53_webhook_ssrf_and_pdf as wave53_pdf_tests

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent


def test_ci_and_dockerfiles_install_poppler_utils() -> None:
    """GitHub Actions workflow, root Dockerfile, and appliance deploy/Dockerfile all install poppler-utils."""
    for rel in (".github/workflows/ci.yml", "Dockerfile", "deploy/Dockerfile"):
        content = (PROJECT_ROOT / rel).read_text(encoding="utf-8")
        assert "poppler-utils" in content, f"Missing poppler-utils package in {rel}"


def test_env_example_documents_siem_webhook_and_upload_limits() -> None:
    """Verify .env.example documents Wave 52-55 SIEM/webhook and upload-ceiling settings."""
    env_example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    for key in (
        "MALVIM_ALLOW_PRIVATE_SIEM_TARGETS=0",
        "MALVIM_MAX_SAMPLE_UPLOAD_BYTES=134217728",
        "MALVIM_WEBHOOK_URL=",
        "MALVIM_WEBHOOK_FORMAT=auto",
        "MALVIM_WEBHOOK_MIN_SCORE=0",
    ):
        assert key in env_example, f"Missing {key} in .env.example"


def test_doctor_checks_yara_yaml_reportlab_and_pdftotext(monkeypatch) -> None:
    """Verify run_doctor_checks verifies YARA/PyYAML/ReportLab and reports pdftotext availability cleanly."""
    report = run_doctor_checks()
    checks = {c.name: c for c in report.checks}

    assert "Core Forensic Python Modules" in checks
    assert checks["Core Forensic Python Modules"].status == "ok"
    assert "YARA" in checks["Core Forensic Python Modules"].message
    assert "PyYAML" in checks["Core Forensic Python Modules"].message
    assert "ReportLab" in checks["Core Forensic Python Modules"].message

    assert "PDF Text Inspection (pdftotext)" in checks
    if shutil.which("pdftotext"):
        assert checks["PDF Text Inspection (pdftotext)"].status == "ok"

    # Simulate minimal host missing pdftotext -> optional warning only, never error
    orig_which = shutil.which

    def _no_pdftotext(cmd: str, *args, **kwargs):
        if cmd == "pdftotext":
            return None
        return orig_which(cmd, *args, **kwargs)

    monkeypatch.setattr(shutil, "which", _no_pdftotext)
    minimal_report = run_doctor_checks()
    minimal_checks = {c.name: c for c in minimal_report.checks}
    assert minimal_checks["PDF Text Inspection (pdftotext)"].status == "warning"
    assert "poppler-utils" in minimal_checks["PDF Text Inspection (pdftotext)"].remediation


def test_wave53_pdf_text_extractor_works_with_and_without_pdftotext(monkeypatch) -> None:
    """Verify Wave 53 PDF text extraction works both via pdftotext and via pure-Python stream decoding."""
    sample_report = {
        "session_id": "sess_w56_pdf_fallback",
        "sample": {"name": "w56_probe.sh", "hashes": {"sha256": "11" * 32}},
        "verdict": {"verdict": "MALICIOUS", "score": 100, "detectedSignatures": ["Honey-Vault Trap"]},
        "honey_vault": {"breached": True, "breaches": [{"decoy_path": "/root/.aws/credentials", "actor_pid": 99, "actor_exe": "/bin/cat"}]},
        "notes": [
            {
                "id": "note_w56",
                "session_id": "sess_w56_pdf_fallback",
                "created_at": "2026-12-27T12:00:00Z",
                "author": "wave56_analyst",
                "title": "Wave 53 Fresh Pin Note",
                "content": "Verified without pdftotext binary.",
                "severity": "high",
                "timestamp_anchor": "T+2.0s",
            }
        ],
    }
    pdf_bytes = _generate_reportlab_pdf(sample_report)

    # 1. Normal PATH (pdftotext if installed)
    if shutil.which("pdftotext"):
        txt_normal = wave53_pdf_tests._extract_pdf_text(pdf_bytes)
        assert "/root/.aws/credentials" in txt_normal
        assert "Wave 53 Fresh Pin Note" in txt_normal

    # 2. Mocked minimal host without pdftotext
    orig_which = shutil.which

    def _no_pdftotext(cmd: str, *args, **kwargs):
        if cmd == "pdftotext":
            return None
        return orig_which(cmd, *args, **kwargs)

    monkeypatch.setattr(shutil, "which", _no_pdftotext)
    txt_fallback = wave53_pdf_tests._extract_pdf_text(pdf_bytes)
    assert "/root/.aws/credentials" in txt_fallback
    assert "Wave 53 Fresh Pin Note" in txt_fallback
