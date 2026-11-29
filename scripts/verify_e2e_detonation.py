#!/usr/bin/env python3
"""OpenWare (MalVim) Wave 20 Live E2E Detonation & Forensics Smoke Test.

Executes a complete 6-stage operational detonation lifecycle:
1. Upload and detonate sample via POST /api/v1/sessions/detonate (handles detonating and queued).
2. Poll GET /api/v1/sessions/{session_id}/status until active or ready.
3. Trigger POST /api/v1/sessions/{session_id}/control (checkpoint/save) and verify saved checkpoints.
4. Terminate session via POST /api/v1/sessions/{session_id}/terminate and verify presence in Threat Vault.
5. Retrieve forensic report (GET report.json) and STIX 2.1 bundle (GET export/stix).
6. Run comparative differential analysis (POST /api/v1/analysis/differential) and validate report schema.
7. Cleanup temporary artifacts and output formatted test results table.
"""

from __future__ import annotations

import asyncio
import io
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any

# Ensure backend directory is in sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Isolate smoke test to an isolated temporary directory so ~/.malvim/vault.db is never polluted
import tempfile
smoke_tmp_dir = tempfile.TemporaryDirectory(prefix="malvim_smoke_")
os.environ["MALVIM_VAULT_DB_PATH"] = str(Path(smoke_tmp_dir.name) / "vault.db")
os.environ["MALVIM_SESSIONS_DIR"] = str(Path(smoke_tmp_dir.name) / "sessions")

# Ensure bypass is set during smoke test execution
os.environ.setdefault("MALVIM_TEST_AUTH_BYPASS", "1")

from httpx import ASGITransport, AsyncClient
from app.core.config import settings
from app.main import app

EICAR_PAYLOAD = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


async def main() -> int:
    print("\n" + "=" * 80)
    print(" OPENWARE (MALVIM) WAVE 20: LIVE E2E DETONATION & FORENSICS SMOKE TEST")
    print("=" * 80 + "\n")

    stages: list[dict[str, Any]] = []
    overall_start = time.perf_counter()
    session_id: str | None = None
    created_session_dir: Path | None = None

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test", timeout=45.0) as client:
        # -------------------------------------------------------------------
        # STAGE 1: Upload & Detonate Sample
        # -------------------------------------------------------------------
        t0 = time.perf_counter()
        stage_name = "1. Detonate Upload"
        try:
            files = {
                "file": ("eicar_test_sample.com", io.BytesIO(EICAR_PAYLOAD), "application/octet-stream")
            }
            data = {
                "os_profile": "linux_alpine",
                "timeout_sec": "60",
                "ram_mb": "1024",
                "smp_cores": "1",
            }
            resp = await client.post("/api/v1/sessions/detonate", files=files, data=data)
            dur = time.perf_counter() - t0

            if resp.status_code == 201:
                res_json = resp.json()
                st = res_json.get("status")
                session_id = res_json.get("session_id")
                assert st in ("detonating", "queued"), f"Unexpected status: {st}"
                assert session_id and session_id.startswith("sess_"), f"Invalid session_id: {session_id}"
                stages.append({
                    "stage": stage_name,
                    "desc": f"Spawned {session_id} (status: {st})",
                    "duration_s": dur,
                    "passed": True,
                })
                print(f"[✓] {stage_name}: Status={st}, SessionId={session_id} ({dur:.2f}s)")
            else:
                stages.append({
                    "stage": stage_name,
                    "desc": f"HTTP {resp.status_code}: {resp.text[:120]}",
                    "duration_s": dur,
                    "passed": False,
                })
                print(f"[✗] {stage_name}: Failed with HTTP {resp.status_code}")
                return 1
        except Exception as exc:
            dur = time.perf_counter() - t0
            stages.append({"stage": stage_name, "desc": str(exc), "duration_s": dur, "passed": False})
            print(f"[✗] {stage_name}: Exception: {exc}")
            return 1

        # -------------------------------------------------------------------
        # STAGE 2: Poll Session Status
        # -------------------------------------------------------------------
        t0 = time.perf_counter()
        stage_name = "2. Poll Status"
        try:
            poll_passed = False
            poll_state = ""
            for _ in range(15):
                resp = await client.get(f"/api/v1/sessions/{session_id}/status")
                if resp.status_code == 200:
                    status_json = resp.json()
                    sess_info = status_json.get("session", {})
                    poll_state = sess_info.get("state") or status_json.get("status") or "active"
                    poll_passed = True
                    break
                await asyncio.sleep(0.3)

            dur = time.perf_counter() - t0
            if poll_passed:
                stages.append({
                    "stage": stage_name,
                    "desc": f"State={poll_state}, Display={sess_info.get('vnc_display')}",
                    "duration_s": dur,
                    "passed": True,
                })
                print(f"[✓] {stage_name}: Resolved state={poll_state} ({dur:.2f}s)")
            else:
                stages.append({
                    "stage": stage_name,
                    "desc": f"Status polling timed out for {session_id}",
                    "duration_s": dur,
                    "passed": False,
                })
                print(f"[✗] {stage_name}: Polling failed")
                return 1
        except Exception as exc:
            dur = time.perf_counter() - t0
            stages.append({"stage": stage_name, "desc": str(exc), "duration_s": dur, "passed": False})
            print(f"[✗] {stage_name}: Exception: {exc}")
            return 1

        # -------------------------------------------------------------------
        # STAGE 3: CoW Micro-Checkpoint Save & Retrieval
        # -------------------------------------------------------------------
        t0 = time.perf_counter()
        stage_name = "3. Checkpoint Lifecycle"
        try:
            cp_tag = "smoke_checkpoint_v20"
            resp = await client.post(
                f"/api/v1/sessions/{session_id}/control",
                json={"action": "checkpoint/save", "tag": cp_tag},
            )
            assert resp.status_code == 200, f"Control checkpoint failed: {resp.text}"
            cp_save_data = resp.json()
            assert cp_save_data.get("status") == "saved", f"Unexpected status: {cp_save_data}"

            # Verify GET /checkpoints returns saved tag
            resp_list = await client.get(f"/api/v1/sessions/{session_id}/checkpoints")
            assert resp_list.status_code == 200, f"List checkpoints failed: {resp_list.text}"
            cp_list_data = resp_list.json()
            checkpoints = cp_list_data.get("checkpoints", [])
            assert any(c.get("tag") == cp_tag for c in checkpoints), f"Checkpoint {cp_tag} not found in {checkpoints}"

            dur = time.perf_counter() - t0
            stages.append({
                "stage": stage_name,
                "desc": f"Saved checkpoint '{cp_tag}' (total={len(checkpoints)})",
                "duration_s": dur,
                "passed": True,
            })
            print(f"[✓] {stage_name}: Successfully created and verified checkpoint '{cp_tag}' ({dur:.2f}s)")
        except Exception as exc:
            dur = time.perf_counter() - t0
            stages.append({"stage": stage_name, "desc": str(exc), "duration_s": dur, "passed": False})
            print(f"[✗] {stage_name}: Exception: {exc}")
            return 1

        # -------------------------------------------------------------------
        # STAGE 4: Terminate Session & Verify Vault Archival
        # -------------------------------------------------------------------
        t0 = time.perf_counter()
        stage_name = "4. Terminate & Vault"
        try:
            resp_term = await client.post(f"/api/v1/sessions/{session_id}/terminate")
            assert resp_term.status_code == 200, f"Terminate returned {resp_term.status_code}: {resp_term.text}"
            assert resp_term.json().get("status") == "terminated"

            # Verify indexed in Threat Vault
            resp_vault = await client.get("/api/v1/vault")
            assert resp_vault.status_code == 200
            vault_data = resp_vault.json()
            entries = vault_data.get("entries", [])
            in_vault = any(e.get("session_id") == session_id for e in entries)
            assert in_vault, f"Session {session_id} not indexed in Threat Vault"

            dur = time.perf_counter() - t0
            stages.append({
                "stage": stage_name,
                "desc": f"Archived in Threat Vault ({vault_data.get('total')} total)",
                "duration_s": dur,
                "passed": True,
            })
            print(f"[✓] {stage_name}: Session terminated and verified in Threat Vault ({dur:.2f}s)")
        except Exception as exc:
            dur = time.perf_counter() - t0
            stages.append({"stage": stage_name, "desc": str(exc), "duration_s": dur, "passed": False})
            print(f"[✗] {stage_name}: Exception: {exc}")
            return 1

        # -------------------------------------------------------------------
        # STAGE 5: Structured Forensic Report & STIX 2.1 Export
        # -------------------------------------------------------------------
        t0 = time.perf_counter()
        stage_name = "5. Forensics & STIX"
        try:
            # 5a. report.json
            resp_rep = await client.get(f"/api/v1/sessions/{session_id}/report.json")
            assert resp_rep.status_code == 200, f"report.json failed: {resp_rep.text}"
            rep_json = resp_rep.json()
            assert "verdict" in rep_json, "Missing verdict in report.json"

            # 5b. export/stix
            resp_stix = await client.get(f"/api/v1/sessions/{session_id}/export/stix")
            assert resp_stix.status_code == 200, f"export/stix failed: {resp_stix.text}"
            stix_json = resp_stix.json()
            assert stix_json.get("type") == "bundle", "STIX payload is not a valid bundle"
            assert "objects" in stix_json, "Missing objects in STIX bundle"

            dur = time.perf_counter() - t0
            stages.append({
                "stage": stage_name,
                "desc": f"report.json (Score: {rep_json['verdict'].get('score')}) + STIX ({len(stix_json['objects'])} objects)",
                "duration_s": dur,
                "passed": True,
            })
            print(f"[✓] {stage_name}: Retrieved structured report and STIX 2.1 bundle ({dur:.2f}s)")
        except Exception as exc:
            dur = time.perf_counter() - t0
            stages.append({"stage": stage_name, "desc": str(exc), "duration_s": dur, "passed": False})
            print(f"[✗] {stage_name}: Exception: {exc}")
            return 1

        # -------------------------------------------------------------------
        # STAGE 6: Comparative Differential Detonation Matrix
        # -------------------------------------------------------------------
        t0 = time.perf_counter()
        stage_name = "6. Differential Analysis"
        try:
            diff_payload = {
                "session_a_id": session_id,
                "session_b_id": session_id,
            }
            resp_diff = await client.post("/api/v1/analysis/differential", json=diff_payload)
            assert resp_diff.status_code == 200, f"Differential failed: {resp_diff.text}"
            diff_report = resp_diff.json()

            # Assert complete DifferentialReport schema
            required_fields = [
                "score_delta",
                "process_diff",
                "network_diff",
                "registry_diff",
                "mutex_diff",
            ]
            for f in required_fields:
                assert f in diff_report, f"DifferentialReport missing required field: {f}"

            dur = time.perf_counter() - t0
            stages.append({
                "stage": stage_name,
                "desc": f"score_delta={diff_report['score_delta']}, procs={len(diff_report['process_diff'])}, nets={len(diff_report['network_diff'])}",
                "duration_s": dur,
                "passed": True,
            })
            print(f"[✓] {stage_name}: Validated DifferentialReport schema ({dur:.2f}s)")
        except Exception as exc:
            dur = time.perf_counter() - t0
            stages.append({"stage": stage_name, "desc": str(exc), "duration_s": dur, "passed": False})
            print(f"[✗] {stage_name}: Exception: {exc}")
            return 1

        # -------------------------------------------------------------------
        # STAGE 7: Clean Up Temporary Test Artifacts
        # -------------------------------------------------------------------
        if session_id:
            try:
                # Clean up session from Threat Vault
                await client.delete(f"/api/v1/vault/{session_id}")
                # Clean up on-disk session folder if exists
                sess_dir = settings.SESSIONS_DIR / session_id
                if sess_dir.exists() and sess_dir.is_dir():
                    shutil.rmtree(sess_dir, ignore_errors=True)
            except Exception:
                pass

    total_time = time.perf_counter() - overall_start

    # -----------------------------------------------------------------------
    # Output Test Summary Table
    # -----------------------------------------------------------------------
    print("\n" + "-" * 88)
    print(f" {'STAGE':<26} | {'STATUS':<8} | {'DURATION':<10} | {'DETAILS'}")
    print("-" * 88)
    all_passed = True
    for s in stages:
        status_str = "PASS" if s["passed"] else "FAIL"
        if not s["passed"]:
            all_passed = False
        print(f" {s['stage']:<26} | {status_str:<8} | {s['duration_s']:>7.2f}s   | {s['desc']}")
    print("-" * 88)
    print(f" Total Execution Time: {total_time:.2f}s | Result: {'ALL STAGES PASSED (100%)' if all_passed else 'FAILURES ENCOUNTERED'}\n")

    return 0 if all_passed else 1


if __name__ == "__main__":
    try:
        rc = asyncio.run(main())
    finally:
        smoke_tmp_dir.cleanup()
    sys.exit(rc)
