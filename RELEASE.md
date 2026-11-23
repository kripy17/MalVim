# OpenWare v1.0.0 Production Release

**OpenWare** is an air-gapped, offline-first dynamic malware analysis workbench and scaled forensic hypervisor cluster designed for security operations centers (SOC), incident responders, and reverse engineers.

---

## 1. System Architecture & Virtualization Specifications

OpenWare executes suspicious samples inside hardware-accelerated, ephemeral clean-room virtual machines with zero kernel contamination and instant rollback:

```
┌────────────────────────────────────────────────────────────────────────┐
│               Air-Gapped Standalone Production Gateway (:8000)          │
│   FastAPI REST API  •  SSE Streams  •  WebSockets  •  React 19 SPA     │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ VirtIO / QMP / TAP
          ┌─────────────────────────┼─────────────────────────┐
          ▼                         ▼                         ▼
┌──────────────────┐      ┌──────────────────┐      ┌──────────────────┐
│   Linux Alpine   │      │   Ubuntu 22.04   │      │    Windows 10    │
│  Kernel 6.6 Virt │      │   Sysmon + audit │      │ VirtIO + Sysmon  │
│  Sub-500ms boot  │      │  Desktop payload │      │ PE / Macro triage│
└──────────────────┘      └──────────────────┘      └──────────────────┘
```

- **Hypervisor Engine**: Linux KVM (`/dev/kvm`) acceleration with QEMU multi-arch emulation (`x86_64`, `i386`, `arm`, `arm64`, `mips`, `mipsel`).
- **Disk Backing**: Copy-On-Write (COW) qcow2 overlays over immutable base images (`guest/images/base_*.qcow2`), securely unlinked on session termination.
- **Out-of-Band Telemetry**: Zero-network VirtIO serial channel (`/dev/virtio-ports/malvim.agent`) streaming raw execve, file writes, memory mutations, and canary events directly to the host.
- **In-Memory Analytics**: Pure-Python Volatility 3 physical memory scanner (DKOM hidden processes, malfind RWX regions with x86/x64 instruction disassembly) and embedded DuckDB SQL telemetry lake.

---

## 2. Deployment Guide

### Option A: Standalone Bare-Metal Appliance (Recommended)

Run the single-port standalone production gateway directly from the repository. Builds the production React 19 frontend and binds FastAPI on port 8000 with zero external Node runtime:

```bash
# 1. Install system prerequisites (Debian / Ubuntu)
sudo apt-get update && sudo apt-get install -y \
  qemu-system-x86 qemu-utils libpcap-dev tcpdump curl tesseract-ocr

# 2. Ensure current user has KVM access
sudo usermod -aG kvm $USER

# 3. Launch production standalone gateway
./scripts/dev.sh --prod
```

Analyst Interface: `http://127.0.0.1:8000`  
Interactive OpenAPI Documentation: `http://127.0.0.1:8000/docs`

---

### Option B: Docker Compose Deployment

Deploy containerized OpenWare with hardware virtualization passthrough and persistent vault storage:

```bash
# Build and launch background service
docker compose up -d

# Inspect health and logs
docker compose ps
docker compose logs -f openware
```

**Resource & Capability Requirements**:
- `/dev/kvm` hardware access
- `CAP_NET_ADMIN` and `CAP_SYS_PTRACE` capabilities
- Volume mounts: `openware_vault` (`/var/lib/openware/vault`) and `./guest/images` (`/app/guest/images`)

---

### Option C: Systemd Service for Headless SOC Appliances

Install OpenWare as an automatic system daemon managed by systemd:

```bash
# 1. Copy service unit definition
sudo cp scripts/openware.service /etc/systemd/system/openware.service

# 2. Reload daemon, enable, and start service
sudo systemctl daemon-reload
sudo systemctl enable --now openware.service

# 3. Check service health
sudo systemctl status openware.service
```

---

## 3. Python Client SDK (`openware_sdk`)

OpenWare includes a standalone, type-safe Python client SDK supporting both synchronous and asynchronous operations.

### Installation
```bash
pip install ./backend
```

### Quickstart Example
```python
from openware_sdk.client import OpenWareClient

# Initialize client
client = OpenWareClient(base_url="http://127.0.0.1:8000", timeout_sec=30.0)

# 1. Query scaled cluster health
status = client.get_cluster_status()
print(f"Cluster Status: {status.status}, Active Workers: {status.active_workers}")

# 2. Enqueue sample for high-priority detonation
task_id = client.submit_task(
    sample_hash="a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0",
    filename="invoice_dropper.elf",
    profile="linux_alpine",
    priority="high",
)
print(f"Task scheduled: {task_id}")

# 3. Search historical Threat Vault
results = client.search_vault(query="miner")
for r in results:
    print(f"Session {r.session_id}: {r.sample_name} (Score: {r.threat_score})")
```

---

## 4. Model Context Protocol (MCP) Integration

OpenWare includes an air-gapped Model Context Protocol (MCP) server providing standard stdio JSON-RPC tools for agentic AI assistants (Claude Desktop, Cursor, Antigravity `agy`).

### Starting the Server
```bash
# Launch MCP server via OpenWare CLI runner
python -m backend.app.cli.runner mcp
```

### Client Configuration Snippet (`claude_desktop_config.json` / `settings.json`)
```json
{
  "mcpServers": {
    "openware": {
      "command": "/home/kripy/Projects/MalVim/.venv/bin/python",
      "args": ["-m", "backend.app.cli.runner", "mcp"],
      "cwd": "/home/kripy/Projects/MalVim",
      "env": {
        "PYTHONPATH": "/home/kripy/Projects/MalVim:/home/kripy/Projects/MalVim/backend"
      }
    }
  }
}
```

### Registered Tools
| Tool Name | Description |
|:---|:---|
| `openware_search_vault` | Cross-pivot search across vault IOCs, hashes, and behavioral tags. |
| `openware_get_session_telemetry` | Retrieve chronological timeline events and network sinks. |
| `openware_get_process_tree` | Query process execution hierarchy, PIDs, and command lines. |
| `openware_query_sql` | Execute sandboxed SQL queries over DuckDB telemetry tables. |
| `openware_get_report` | Retrieve full or summary forensic report with MITRE ATT&CK mappings. |
| `openware_get_cluster_status` | Inspect multi-lane queue depths, VM pools, and threat harvester health. |
| `openware_detonate_sample` | Programmatically submit a sample for execution in the cluster. |

---

## 5. REST API Reference Overview

| Method | Endpoint | Description |
|:---|:---|:---|
| `GET` | `/health` | Production gateway health probe. |
| `GET` | `/api/v1/system/doctor` | Self-diagnostic hardware, hypervisor, and dependency report. |
| `POST` | `/api/v1/sessions/detonate` | Submit and launch live VM malware detonation. |
| `POST` | `/api/v1/sessions/{id}/control` | Hardware control actions (`exec`, `pause`, `resume`, `reboot`, `snapshot`, `loadvm`, `panic`). |
| `GET` | `/api/v1/sessions/{id}/events` | SSE live telemetry event stream. |
| `GET` | `/api/v1/sessions/{id}/timeline` | Chronological list of recorded events. |
| `GET` | `/api/v1/sessions/{id}/network/sinks` | DNS queries, HTTP flows, and TCP/UDP connections. |
| `GET` | `/api/v1/sessions/{id}/verdict` | Real-time threat score and MITRE ATT&CK confidence rating. |
| `POST` | `/api/v1/sessions/{id}/memory/dump` | Generate physical guest memory snapshot. |
| `POST` | `/api/v1/sessions/{id}/memory/scan` | Volatility 3 memory scan (DKOM, malfind RWX, sockets). |
| `GET` | `/api/v1/sessions/{id}/report.pdf` | Executive PDF forensic report. |
| `GET` | `/api/v1/sessions/{id}/report.html` | Standalone interactive HTML report. |
| `GET` | `/api/v1/sessions/{id}/export/stix` | OASIS STIX 2.1 threat intelligence bundle. |
| `GET` | `/api/v1/sessions/{id}/export/bundle` | Cryptographically signed `.openware` case archive. |
| `GET` | `/api/v1/vault` | Threat Vault catalog of historical sessions. |
| `POST` | `/api/v1/vault/retro_hunt` | Multi-engine retrospective search (Sigma YAML & YARA). |
| `POST` | `/api/v1/analysis/differential` | Side-by-side behavioral matrix diff and evasion analysis. |
| `GET` | `/api/v1/cluster/status` | Multi-lane queue depth and pre-warmed VM pool telemetry. |
| `POST` | `/api/v1/cluster/tasks` | Enqueue sample into cluster priority queue. |
| `POST` | `/api/v1/cluster/harvester/poll` | Trigger autonomous OSINT threat harvester crawl. |

---

## 6. Verification & Test Coverage

OpenWare is tested continuously against real hypervisor sessions, synthetic malware payloads, and cross-platform benchmarks:
- **Unit & Integration Suite**: 314 tests passing (`PYTHONPATH=backend pytest backend/tests/ -q`)
- **E2E Automated Regression**: 10/10 sequential subsystems passing (`python scripts/execute_e2e_regression.py`)
- **Multi-Page Playwright Visual Audit**: 8/8 core views passing with 0 console errors, 0 page errors, and 0 horizontal overflow at 1440×900 (`scripts/verify_slice6_release_e2e.cjs`)
- **Bundle Optimization**: Production bundle chunks strictly under 400 kB with React lazy code-splitting.
