"""Wave 43 Tests: Secret/CORS Hardening, Remaining Router RBAC Coverage & VNC WebSocket Proxy.

Validates (with MALVIM_TEST_AUTH_BYPASS=0 and AUTH_ENABLED=True):
1. CORS default origins exclude `*` wildcard when paired with allow_credentials=True.
2. CSPRNG runtime secret generation persists mode 0600 secrets.env, avoids legacy static
   literals, and signs/verifies .openware case bundles using settings.BUNDLE_SIGNING_KEY.
3. Analysis (`/analysis`, `/purple_team`, `/botnet`), Vault (`/vault`), and Cluster (`/cluster`)
   routers enforce RBAC (`401` anonymous, `403` analyst on `/cluster/audit`, `200` admin).
4. Dynamic `/api/v1/sessions/{id}/vnc` WebSocket proxy enforces authentication (cookie, header,
   or `?token=<jwt>`), rejects anonymous/`?api_key=`/bad-token connections, and bidirectionally
   relays binary RFB frames against an upstream RFB WebSocket server.
"""

from __future__ import annotations

import asyncio
import io
import os
import stat
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import websockets
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient
from starlette.websockets import WebSocketDisconnect

from app.api.sessions import get_manager, set_manager
from app.core.auth import create_access_token
from app.core.config import SECRET_ENV_KEYS, resolve_runtime_secrets, settings
from app.hypervisor.models import SessionState
from app.hypervisor.session_manager import SessionManager
from app.main import app
from app.reporting.case_bundle import build_case_bundle, verify_case_bundle

LEGACY_STATIC_DEFAULTS = {
    "openware-admin-secret-key",
    "openware-analyst-secret-key",
    "malvim-soc-jwt-secret-token-32bytes-hex",
    "openware-forensic-integrity-key",
}


def _without_auth_bypass():
    class _Ctx:
        def __enter__(self):
            self.prev_bypass = os.environ.get("MALVIM_TEST_AUTH_BYPASS")
            self.prev_auth_enabled = settings.AUTH_ENABLED
            os.environ["MALVIM_TEST_AUTH_BYPASS"] = "0"
            object.__setattr__(settings, "AUTH_ENABLED", True)
            return self

        def __exit__(self, exc_type, exc, tb):
            object.__setattr__(settings, "AUTH_ENABLED", self.prev_auth_enabled)
            if self.prev_bypass is None:
                os.environ.pop("MALVIM_TEST_AUTH_BYPASS", None)
            else:
                os.environ["MALVIM_TEST_AUTH_BYPASS"] = self.prev_bypass

    return _Ctx()


def test_wave43_cors_no_wildcard_and_csprng_secrets(tmp_path: Path, monkeypatch):
    """Verify CORS excludes wildcard by default and CSPRNG secrets persist with mode 0600."""
    monkeypatch.delenv("OPENWARE_CORS_ORIGINS", raising=False)
    origins = settings.cors_origins
    assert "*" not in origins
    assert "http://localhost:5173" in origins
    assert "http://127.0.0.1:8000" in origins

    # Ensure active settings use non-legacy secrets
    for field_name in ("ADMIN_API_KEY", "ANALYST_API_KEY", "JWT_SECRET", "BUNDLE_SIGNING_KEY"):
        val = getattr(settings, field_name)
        assert val and len(val) >= 32
        assert val not in LEGACY_STATIC_DEFAULTS

    # Verify CSPRNG generation + 0600 file permissions + idempotent reload + env override
    for k in SECRET_ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("MALVIM_TEST_AUTH_BYPASS", "0")

    secrets_path = tmp_path / "malvim_cfg" / "secrets.env"
    first = resolve_runtime_secrets(secrets_file=secrets_path, persist=True)
    assert secrets_path.is_file()
    mode = stat.S_IMODE(secrets_path.stat().st_mode)
    assert mode == 0o600, f"Expected 0600 permissions, got {oct(mode)}"

    for k in SECRET_ENV_KEYS:
        assert len(first[k]) == 64
        assert first[k] not in LEGACY_STATIC_DEFAULTS

    second = resolve_runtime_secrets(secrets_file=secrets_path, persist=True)
    assert second == first

    # Case bundle builds & verifies cleanly using settings.BUNDLE_SIGNING_KEY (never legacy default)
    sess_dir = tmp_path / "sess_bundle_test"
    sess_dir.mkdir(parents=True, exist_ok=True)
    (sess_dir / "report.json").write_text('{"session_id": "sess_w43_b", "events": []}', encoding="utf-8")
    bundle_path = build_case_bundle(sess_dir, "sess_w43_b")
    ok, _manifest, errors = verify_case_bundle(bundle_path)
    assert ok, f"Case bundle signature verification failed: {errors}"
    ok_legacy, _, _ = verify_case_bundle(bundle_path, secret_key="openware-forensic-integrity-key")
    assert not ok_legacy


@pytest.mark.asyncio
async def test_wave43_remaining_routers_enforce_rbac():
    """Verify analysis, purple_team, botnet, vault, and cluster enforce analyst/admin RBAC."""
    transport = ASGITransport(app=app)
    analyst_headers = {"X-API-Key": settings.ANALYST_API_KEY}
    admin_headers = {"X-API-Key": settings.ADMIN_API_KEY}

    with _without_auth_bypass():
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Anonymous rejected with 401 across all newly protected routers
            unauth_reqs = [
                client.post(
                    "/api/v1/analysis/triage_elf",
                    files={"file": ("sample.elf", io.BytesIO(b"\x7fELF" + b"\x00" * 60), "application/octet-stream")},
                ),
                client.get("/api/v1/purple_team/catalog"),
                client.get("/api/v1/botnet/dictionary"),
                client.get("/api/v1/vault"),
                client.get("/api/v1/vault/sess_nonexistent/sample"),
                client.get("/api/v1/cluster/status"),
                client.get("/api/v1/cluster/audit"),
            ]
            responses = await asyncio.gather(*unauth_reqs)
            for r in responses:
                assert r.status_code == 401, f"Expected 401 on {r.request.url}, got {r.status_code}"

            # 2. Analyst succeeds on analyst routes, rejected (403) on /cluster/audit
            r_pt = await client.get("/api/v1/purple_team/catalog", headers=analyst_headers)
            assert r_pt.status_code == 200
            r_bot = await client.get("/api/v1/botnet/dictionary", headers=analyst_headers)
            assert r_bot.status_code == 200
            r_vault = await client.get("/api/v1/vault", headers=analyst_headers)
            assert r_vault.status_code == 200
            r_sample = await client.get("/api/v1/vault/sess_nonexistent/sample", headers=analyst_headers)
            assert r_sample.status_code == 404  # Authorized past auth dependency
            r_cluster = await client.get("/api/v1/cluster/status", headers=analyst_headers)
            assert r_cluster.status_code == 200

            r_audit_analyst = await client.get("/api/v1/cluster/audit", headers=analyst_headers)
            assert r_audit_analyst.status_code == 403

            # 3. Admin succeeds (200) on /cluster/audit
            r_audit_admin = await client.get("/api/v1/cluster/audit", headers=admin_headers)
            assert r_audit_admin.status_code == 200
            assert isinstance(r_audit_admin.json(), list)


def test_wave43_vnc_websocket_proxy_auth_and_binary_relay(tmp_path: Path):
    """Verify /api/v1/sessions/{id}/vnc enforces auth and relays binary RFB frames bidirectionally."""
    # Start a local upstream mock RFB WebSocket echo server on a background thread
    server_ready = threading.Event()
    port_holder: dict[str, int] = {}
    stop_holder: dict[str, tuple[asyncio.AbstractEventLoop, asyncio.Future]] = {}

    def _run_mock_rfb_ws():
        async def _main():
            async def _handler(ws):
                await ws.send(b"RFB 003.008\n")
                async for msg in ws:
                    if isinstance(msg, (bytes, bytearray)):
                        await ws.send(b"ECHO:" + bytes(msg))
                    else:
                        await ws.send("ECHO:" + str(msg))

            srv = await websockets.serve(_handler, "127.0.0.1", 0)
            port_holder["port"] = srv.sockets[0].getsockname()[1]
            stop_fut: asyncio.Future = asyncio.get_running_loop().create_future()
            stop_holder["ctrl"] = (asyncio.get_running_loop(), stop_fut)
            server_ready.set()
            await stop_fut
            srv.close()
            await srv.wait_closed()

        asyncio.run(_main())

    t = threading.Thread(target=_run_mock_rfb_ws, daemon=True)
    t.start()
    assert server_ready.wait(timeout=5.0)
    ws_port = port_holder["port"]

    old_mgr = get_manager()
    mgr = SessionManager(sessions_dir=tmp_path / "ws_sessions")
    sess_id = "sess_w43_ws_mock"

    class _MockVncSession:
        session_id = sess_id

        def __init__(self, port: int) -> None:
            self.ws_port = port
            self.status = SimpleNamespace(state=SessionState.RUNNING)

        async def terminate(self, *_args, **_kwargs) -> None:
            self.status.state = SessionState.TERMINATED

    mgr._sessions[sess_id] = _MockVncSession(ws_port)
    set_manager(mgr)

    analyst_jwt = create_access_token(user_id="w43_vnc_analyst", role="analyst")

    try:
        with _without_auth_bypass():
            with TestClient(app) as client:
                # 1. Unauthenticated WS rejected
                with pytest.raises(WebSocketDisconnect):
                    with client.websocket_connect(f"/api/v1/sessions/{sess_id}/vnc"):
                        pass

                # 2. ?api_key= leak rejected
                with pytest.raises(WebSocketDisconnect):
                    with client.websocket_connect(
                        f"/api/v1/sessions/{sess_id}/vnc?api_key={settings.ANALYST_API_KEY}"
                    ):
                        pass

                # 3. Invalid ?token= rejected
                with pytest.raises(WebSocketDisconnect):
                    with client.websocket_connect(f"/api/v1/sessions/{sess_id}/vnc?token=invalid.jwt.tok"):
                        pass

                # 4. Valid ?token=<jwt> connects & relays binary RFB frames cleanly
                with client.websocket_connect(
                    f"/api/v1/sessions/{sess_id}/vnc?token={analyst_jwt}",
                    subprotocols=["binary"],
                ) as ws:
                    banner = ws.receive_bytes()
                    assert banner == b"RFB 003.008\n"
                    ws.send_bytes(b"RFB 003.008\n")
                    echoed = ws.receive_bytes()
                    assert echoed == b"ECHO:RFB 003.008\n"

                # 5. HttpOnly cookie auth also succeeds
                client.cookies.set("openware_access_token", analyst_jwt)
                with client.websocket_connect(f"/api/v1/sessions/{sess_id}/vnc") as ws_cookie:
                    banner2 = ws_cookie.receive_bytes()
                    assert banner2 == b"RFB 003.008\n"
                client.cookies.clear()
    finally:
        set_manager(old_mgr)
        if "ctrl" in stop_holder:
            loop, fut = stop_holder["ctrl"]
            loop.call_soon_threadsafe(fut.set_result, None)
        t.join(timeout=3.0)
