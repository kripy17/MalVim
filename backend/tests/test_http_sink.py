"""Tests for MalVim Synthetic HTTP / HTTPS Sink."""

import asyncio
import httpx
import pytest
from app.network.http_sink import HttpSink


@pytest.mark.asyncio
async def test_http_sink_get_request():
    """Verify HTTP GET request returns 200 OK and registers telemetry."""
    sink = HttpSink(host="127.0.0.1", port=18080, is_ssl=False, session_id="test_http_sess")
    await sink.start()

    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get("http://127.0.0.1:18080/api/v1/test", timeout=3.0)
            assert resp.status_code == 200
            data = resp.json()
            assert data["status"] == "ok"
            assert data["sink"] == "malvim"

        await asyncio.sleep(0.05)
        assert len(sink.captured_events) >= 1
        event = sink.captured_events[0]
        assert event.category == "network"
        assert event.action == "http_request"
        assert event.target is not None
        assert event.target.details.get("path") == "/api/v1/test"
        assert event.target.details.get("method") == "GET"

        assert len(sink.captured_sinks) >= 1
        sink_entry = sink.captured_sinks[0]
        assert sink_entry.type == "http"
        assert "GET /api/v1/test" in sink_entry.request
        assert sink_entry.response == "200 OK"
    finally:
        await sink.stop()


@pytest.mark.asyncio
async def test_http_sink_suspicious_payload():
    """Verify requests with suspicious paths (e.g. /gate.php) are tagged suspicious."""
    sink = HttpSink(host="127.0.0.1", port=18081, is_ssl=False, session_id="test_http_c2")
    await sink.start()

    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                "http://127.0.0.1:18081/gate.php",
                content=b"bot_id=12345&cmd=ping",
                headers={"User-Agent": "winhttp"},
                timeout=3.0,
            )
            assert resp.status_code == 200

        await asyncio.sleep(0.05)
        assert len(sink.captured_events) >= 1
        event = sink.captured_events[0]
        assert event.severity == "suspicious"
        assert "T1071.001" in event.tags
        assert "c2-http" in event.tags
    finally:
        await sink.stop()


@pytest.mark.asyncio
async def test_http_sink_connect_method():
    """Verify HTTP CONNECT proxy tunnel requests return 200 Connection Established."""
    sink = HttpSink(host="127.0.0.1", port=18082, is_ssl=False, session_id="test_http_tunnel")
    await sink.start()

    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", 18082)
        writer.write(b"CONNECT c2.server.com:443 HTTP/1.1\r\nHost: c2.server.com:443\r\n\r\n")
        await writer.drain()

        resp_line = await reader.readline()
        assert b"200 Connection Established" in resp_line
        writer.close()
        await writer.wait_closed()
    finally:
        await sink.stop()

