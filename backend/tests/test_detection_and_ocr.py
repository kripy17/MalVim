"""Unit & Integration Tests for Phase 10: Detection Engine, Scrubber OCR, & Explainable Verdicts.

Tests:
1. KeyframeOcrEngine text extraction & keyframe search.
2. Fast search API endpoint GET /api/v1/sessions/{session_id}/keyframes/search?q=...
3. Mathematical threat score provenance summation: sum(item['points']) == verdict.score.
4. Coverage blind-spot diagnostics engine.
5. Cobalt Strike beacon parser & Didier Stevens 1768 XOR 0x2E / 0x69 config decoder.
"""

import io
import struct
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw

from app.analysis.blind_spots import BlindSpotDetector
from app.analysis.ocr_engine import KeyframeOcrEngine
from app.analysis.rat_decoders import CobaltStrikeBeaconParser, parse_cobalt_strike_beacon
from app.analysis.static_pipeline import StaticAnalysisResult
from app.analysis.verdict import VerdictSummary, calculate_verdict
from app.main import app
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent, NetworkSinkEntry


# ---------------------------------------------------------------------------
# 1. Keyframe OCR Engine Tests
# ---------------------------------------------------------------------------

def test_ocr_engine_extracts_text_from_image():
    """Verify KeyframeOcrEngine extracts printable text from rendered PNG."""
    # Render a high-contrast synthetic image with legible text
    img = Image.new("RGB", (640, 200), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.text((20, 40), "CRITICAL ALERT: RANSOMWARE LOCKED", fill=(0, 0, 0))
    draw.text((20, 90), "PAY BITCOIN TO DECRYPT FILES", fill=(0, 0, 0))

    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
        img_path = tf.name
        img.save(img_path, format="PNG")

    try:
        text = KeyframeOcrEngine.ocr_image_sync(img_path)
        assert isinstance(text, str)
        # Even if tesseract returns partial lowercase/uppercase OCR, check keywords
        cleaned = text.upper()
        assert "ALERT" in cleaned or "RANSOMWARE" in cleaned or "BITCOIN" in cleaned or "FILES" in cleaned or "DECRYPT" in cleaned or "LOCKED" in cleaned
    finally:
        Path(img_path).unlink(missing_ok=True)


def test_ocr_engine_search_keyframes():
    """Verify search_keyframes matches query terms and returns bounded context snippets."""
    keyframes = [
        {
            "relative_sec": 12.5,
            "label": "Desktop Idle",
            "ocr_text": "Recycle Bin\nComputer\nGoogle Chrome",
        },
        {
            "relative_sec": 38.0,
            "label": "Ransomware Note Displayed",
            "ocr_text": "YOUR FILES HAVE BEEN ENCRYPTED!\nPlease send 0.5 BTC to unlock your computer.",
        },
        {
            "relative_sec": 45.2,
            "label": "Tor Browser Download",
            "ocr_text": "Downloading Tor Browser from secure onion mirror...",
        },
    ]

    matches = KeyframeOcrEngine.search_keyframes(keyframes, "encrypted")
    assert len(matches) == 1
    assert matches[0]["relative_sec"] == 38.0
    assert matches[0]["label"] == "Ransomware Note Displayed"
    assert "ENCRYPTED" in matches[0]["matched_snippet"].upper()

    # Case-insensitive search
    matches_btc = KeyframeOcrEngine.search_keyframes(keyframes, "btc")
    assert len(matches_btc) == 1
    assert matches_btc[0]["relative_sec"] == 38.0

    # Search term not found
    matches_none = KeyframeOcrEngine.search_keyframes(keyframes, "nonexistent_term")
    assert len(matches_none) == 0


# ---------------------------------------------------------------------------
# 2. Keyframe Search API Endpoint Tests
# ---------------------------------------------------------------------------

def test_api_keyframes_search_endpoint():
    """Verify GET /api/v1/sessions/{session_id}/keyframes/search?q=... returns matches."""
    client = TestClient(app)

    mock_session = MagicMock()
    mock_session.keyframes = [
        {
            "relative_sec": 22.0,
            "label": "Desktop Clean",
            "ocr_text": "Windows Desktop Explorer System",
        },
        {
            "relative_sec": 55.4,
            "label": "LockScreen Dropped",
            "ocr_text": "ATTENTION: System files encrypted by LockBit 3.0",
        },
    ]

    with patch("app.api.sessions.get_manager") as mock_mgr:
        mock_mgr.return_value.get_session.return_value = mock_session

        resp = client.get("/api/v1/sessions/sess_test_123/keyframes/search?q=lockbit")
        assert resp.status_code == 200
        data = resp.json()
        assert data["session_id"] == "sess_test_123"
        assert data["total_matches"] == 1
        assert len(data["matches"]) == 1
        assert data["matches"][0]["relative_sec"] == 55.4
        assert "LockBit" in data["matches"][0]["matched_snippet"]


# ---------------------------------------------------------------------------
# 3. Mathematical Score Provenance Tests (100% accounted for)
# ---------------------------------------------------------------------------

def test_score_provenance_sum_matches_score_clean():
    """Verify benign session score provenance summation equals 0."""
    ev = GuestEvent(
        session_id="test_clean",
        relative_sec=1.0,
        category="process",
        action="execve",
        actor=ActorInfo(pid=10, exe="/bin/ls"),
        severity="clean",
    )
    verdict = calculate_verdict([ev])
    assert verdict.score == 0
    assert sum(item["points"] for item in verdict.score_breakdown) == verdict.score
    assert len(verdict.score_breakdown) == 0


def test_score_provenance_sum_matches_score_suspicious():
    """Verify suspicious session score provenance summation equals composite score."""
    ev1 = GuestEvent(
        session_id="test_prov",
        relative_sec=1.5,
        category="process",
        action="execve",
        actor=ActorInfo(pid=100, exe="/bin/bash"),
        tags=["T1059.004"],
        severity="suspicious",
    )
    ev2 = GuestEvent(
        session_id="test_prov",
        relative_sec=2.5,
        category="file",
        action="chmod",
        tags=["T1222.002"],
        severity="suspicious",
    )

    verdict = calculate_verdict([ev1, ev2])
    assert verdict.score >= 21
    total_breakdown_points = sum(item["points"] for item in verdict.score_breakdown)
    assert total_breakdown_points == verdict.score
    assert len(verdict.score_breakdown) > 0
    # Every item must have rule, technique_id, points, reason, and category
    for item in verdict.score_breakdown:
        assert "rule" in item
        assert "technique_id" in item
        assert "points" in item
        assert "reason" in item
        assert "category" in item
        assert item["points"] > 0


def test_score_provenance_sum_matches_score_honeytoken_trip():
    """Verify conclusive honeytoken exfiltration sets score=100 with exact breakdown."""
    ev = GuestEvent(
        session_id="test_prov_ht",
        relative_sec=10.0,
        category="network",
        action="honeytoken_exfiltration",
        actor=ActorInfo(pid=500, exe="curl"),
        tags=["honeytoken:tripped", "T1555", "T1048"],
        severity="malicious",
    )

    verdict = calculate_verdict([ev])
    assert verdict.score == 100
    assert verdict.verdict == "MALICIOUS"
    total_breakdown_points = sum(item["points"] for item in verdict.score_breakdown)
    assert total_breakdown_points == 100
    assert any(b["rule"] == "Conclusive Infostealer Exfiltration" for b in verdict.score_breakdown)


def test_score_provenance_sum_matches_score_ransomware_canary():
    """Verify ransomware canary trip elevates score >= 95 with exact provenance."""
    ev = GuestEvent(
        session_id="test_prov_rw",
        relative_sec=8.2,
        category="file",
        action="ransomware_canary_tripped",
        actor=ActorInfo(pid=888, exe="wannacry.exe"),
        tags=["data_encrypted", "T1486"],
        severity="malicious",
    )

    verdict = calculate_verdict([ev])
    assert verdict.score >= 95
    assert verdict.verdict == "MALICIOUS"
    total_breakdown_points = sum(item["points"] for item in verdict.score_breakdown)
    assert total_breakdown_points == verdict.score


def test_score_provenance_sum_matches_score_rat_config():
    """Verify extracted RAT config elevates score >= 75 with exact provenance."""
    static_res = StaticAnalysisResult(
        name="payload.exe",
        size_bytes=4096,
        hashes={"sha256": "1234", "md5": "5678"},
        mime_type="application/octet-stream",
        architecture="Windows PE x86",
        extracted_configs=[{
            "family": "CobaltStrike",
            "c2_servers": ["c2.apt29.ru:443"],
            "mutex": "Global\\MSSE-1234",
            "encryption_key": "aabbcc",
        }],
        initial_risk="malicious",
    )

    verdict = calculate_verdict([], static_result=static_res)
    assert verdict.score >= 75
    assert verdict.verdict == "MALICIOUS"
    total_breakdown_points = sum(item["points"] for item in verdict.score_breakdown)
    assert total_breakdown_points == verdict.score


# ---------------------------------------------------------------------------
# 4. Coverage Blind-Spot Detection Tests
# ---------------------------------------------------------------------------

def test_blind_spots_detection_rules():
    """Verify BlindSpotDetector identifies unobserved and simulated conditions."""
    # Case 1: Sleep loop acceleration
    events_sleep = [
        GuestEvent(
            session_id="sess_bs_1",
            relative_sec=5.0,
            category="process",
            action="sleep_bomb_detected",
            actor=ActorInfo(pid=123, exe="dropper.exe"),
            tags=["T1497.003"],
            severity="suspicious",
        )
    ]
    bs_sleep = BlindSpotDetector.detect_blind_spots(events_sleep)
    types_sleep = [b["type"] for b in bs_sleep]
    assert "sleep_acceleration" in types_sleep
    assert any("Sleep Loop Accelerated" in b["title"] for b in bs_sleep)

    # Case 2: Anti-analysis hypervisor probing
    events_anti = [
        GuestEvent(
            session_id="sess_bs_2",
            relative_sec=2.0,
            category="registry",
            action="RegOpenKeyEx",
            actor=ActorInfo(pid=222, exe="loader.exe"),
            target=EventTarget(path="HARDWARE\\Description\\System\\BIOS"),
            tags=["T1497.001"],
            severity="suspicious",
        )
    ]
    bs_anti = BlindSpotDetector.detect_blind_spots(events_anti)
    types_anti = [b["type"] for b in bs_anti]
    assert "anti_analysis_probed" in types_anti

    # Case 3: External C2 sinked flow
    sinks = [
        NetworkSinkEntry(
            id="sink_test_1",
            timestamp="12:00:01",
            relative_sec=1.0,
            type="https",
            request="evil-c2-channel.org:443",
            response="HTTP 200 OK Synthetic Sink",
            pid=333,
            bytes=256,
            status="sinked",
        )
    ]
    bs_sinks = BlindSpotDetector.detect_blind_spots([], network_sinks=sinks)
    types_sinks = [b["type"] for b in bs_sinks]
    assert "c2_sink_simulated" in types_sinks
    assert any("Simulated C2 Sinkhole" in b["title"] for b in bs_sinks)

    # Case 4: Short execution window (<5.0s)
    events_short = [
        GuestEvent(
            session_id="sess_bs_4",
            relative_sec=1.5,
            category="process",
            action="exit_group",
            actor=ActorInfo(pid=1, exe="/bin/sh"),
            severity="clean",
        )
    ]
    bs_short = BlindSpotDetector.detect_blind_spots(events_short, session_duration_sec=2.0)
    types_short = [b["type"] for b in bs_short]
    assert "short_execution_window" in types_short


# ---------------------------------------------------------------------------
# 5. Cobalt Strike Beacon & RAT Config Parser Tests (Didier Stevens 1768)
# ---------------------------------------------------------------------------

def _build_synthetic_cobalt_strike_beacon(xor_key: int = 0x2E) -> bytes:
    """Construct authentic 4096-byte TLV Cobalt Strike beacon config block."""
    block = bytearray(4096)
    offset = 0

    def add_setting(s_type: int, v_type: int, raw_val: bytes):
        nonlocal offset
        v_len = len(raw_val)
        struct.pack_into(">HHH", block, offset, s_type, v_type, v_len)
        offset += 6
        block[offset : offset + v_len] = raw_val
        offset += v_len

    # Setting 1: beacon_type (short = 0 for standard HTTP beacon)
    add_setting(1, 1, struct.pack(">H", 0))

    # Setting 2: port (short = 443)
    add_setting(2, 1, struct.pack(">H", 443))

    # Setting 3: sleep_time_ms (int = 45000)
    add_setting(3, 2, struct.pack(">I", 45000))

    # Setting 5: jitter_percent (short = 20)
    add_setting(5, 1, struct.pack(">H", 20))

    # Setting 7: public_key (bytes RSA key)
    add_setting(7, 3, b"\x30\x82\x01\x0A\x02\x82\x01\x01\x00\xAA\xBB\xCC\xDD")

    # Setting 8: c2_server (string)
    add_setting(8, 3, b"stage2.apt-command.org\x00")

    # Setting 9: user_agent (string)
    add_setting(9, 3, b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) MalVim-Agent/1.0\x00")

    # Setting 10: http_post_uri (string)
    add_setting(10, 3, b"/api/v2/submit.php\x00")

    # Setting 37: watermark (int = 133742)
    add_setting(37, 2, struct.pack(">I", 133742))

    # XOR encode entire block
    encoded_block = bytes([b ^ xor_key for b in block])

    # Surround with 512 bytes of decoy binary padding
    return b"\x90" * 512 + encoded_block + b"\xCC" * 512


def test_cobalt_strike_beacon_parser_v3_xor_2e():
    """Verify Didier Stevens pattern parser extracts Cobalt Strike v3 beacon config (XOR 0x2E)."""
    raw_payload = _build_synthetic_cobalt_strike_beacon(xor_key=0x2E)

    config = parse_cobalt_strike_beacon(raw_payload)
    assert config is not None
    assert config["family"] == "CobaltStrike"
    assert config["version"] == "v3"
    assert config["xor_mask"] == "0x2E"
    assert config["port"] == 443
    assert config["sleep_time_ms"] == 45000
    assert config["jitter_percent"] == 20
    assert config["watermark"] == 133742
    assert config["c2_server"] == "stage2.apt-command.org"
    assert "stage2.apt-command.org" in config["c2_servers"]
    assert config["user_agent"] == "Mozilla/5.0 (Windows NT 10.0; Win64; x64) MalVim-Agent/1.0"
    assert config["http_post_uri"] == "/api/v2/submit.php"
    assert config["public_key"].startswith("3082010a")


def test_cobalt_strike_beacon_parser_v4_xor_69():
    """Verify Didier Stevens pattern parser extracts Cobalt Strike v4 beacon config (XOR 0x69)."""
    raw_payload = _build_synthetic_cobalt_strike_beacon(xor_key=0x69)

    config = parse_cobalt_strike_beacon(raw_payload)
    assert config is not None
    assert config["family"] == "CobaltStrike"
    assert config["version"] == "v4"
    assert config["xor_mask"] == "0x69"
    assert config["port"] == 443
    assert config["sleep_time_ms"] == 45000
    assert config["c2_server"] == "stage2.apt-command.org"
    assert config["watermark"] == 133742
