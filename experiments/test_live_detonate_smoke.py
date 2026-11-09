import sys
sys.path.insert(0, "/home/kripy/Projects/MalVim")
import asyncio
import io
import time
from pathlib import Path
from httpx import ASGITransport, AsyncClient
from backend.app.main import app
from backend.app.api.sessions import get_manager

async def test_detonate():
    print("1. Preparing sample payload: samples/crypto_miner_sim.sh")
    sample_file = Path("/home/kripy/Projects/MalVim/samples/crypto_miner_sim.sh")
    sample_content = sample_file.read_bytes()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        print("2. Sending POST /api/v1/sessions/detonate...")
        files = {
            "file": ("crypto_miner_sim.sh", io.BytesIO(sample_content), "text/x-shellscript")
        }
        data = {
            "os_profile": "linux_alpine",
            "timeout_sec": "30",
            "enable_network": "true",
            "ram_mb": "1024",
            "smp_cores": "1"
        }
        resp = await client.post("/api/v1/sessions/detonate", files=files, data=data)
        print("Response status:", resp.status_code)
        if resp.status_code != 201:
            print("Error detail:", resp.text)
            return

        res_json = resp.json()
        session_id = res_json["session_id"]
        print("✓ Spawned session ID:", session_id)
        print("  VNC URL:", res_json.get("vnc_url"))
        print("  Static Findings:", res_json.get("static_findings"))

        # Monitor for 5 seconds
        print("3. Polling session state for 5 seconds...")
        for i in range(5):
            await asyncio.sleep(1)
            sess_resp = await client.get(f"/api/v1/sessions/{session_id}")
            s_data = sess_resp.json()
            print(f"   [T+{i+1}s] State: {s_data.get('state')} | Time remaining: {s_data.get('time_remaining_sec')}s | QEMU PID: {s_data.get('qemu_pid')}")

        # Terminate cleanly
        print("4. Triggering clean termination...")
        term_resp = await client.post(f"/api/v1/sessions/{session_id}/terminate")
        print("Termination status:", term_resp.status_code)

if __name__ == "__main__":
    asyncio.run(test_detonate())
