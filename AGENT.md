# MalVim Agent Operations Manual (AGENT.md)

Welcome, Agent. This document is the primary operating manual and state synchronization file for all AI coding agents working on **MalVim** (Malware Virtual Machine).

---

## 1. Project Mission & Identity

**MalVim** is an offline-first, interactive, open-source dynamic malware analysis workbench inspired by **ANY.RUN**:
- **Dual-Deck Analyst Cockpit**: Left Deck (HTML5 noVNC canvas with sub-50ms latency) + Right Deck (Live process causality DAG, real-time telemetry stream, ATT&CK matrix).
- **Interactive Control**: Analysts click prompts, fill fake dialogs, extend runtime (`+60s`), and observe execution live.
- **Sub-2-Second Snapshot Rollback**: Backed by Linux QEMU/KVM (`/dev/kvm`) copy-on-write (`qcow2`) overlays.
- **Out-of-Band Telemetry Tap**: Telemetry flows over virtual serial lines (`virtio-serial`), isolated from guest network stack.
- **Air-Gapped Network Simulation**: Isolated Linux bridge (`br_malvim`) with wildcard DNS, synthetic HTTP/HTTPS sinks, and full `tcpdump` PCAP recording.

---

## 2. Non-Negotiable Operational Rules

1. **Strict Clean-Room MIT Licensing**:
   - MalVim is 100% MIT-licensed.
   - Untracked reference repositories in `refs/` (`CAPEv2`, `cuckoo3`, `drakvuf-sandbox`, `flare-fakenet-ng`, `noVNC`, `anyrun`) are studied for behavioral and architectural modeling only.
   - **NEVER** copy code, internal variable names, class names, or function signatures from `refs/`.
2. **Honest Telemetry Only**:
   - Zero synthetic/fake telemetry in production pipelines.
   - Every production event originates from a real kernel probe, static parser, or network sink.
   - In UI dev mode, explicit mock toggles are clearly labeled.
3. **Lean Architecture, Zero Bloat**:
   - Minimal SQLite WAL schema.
   - No sprawling multi-migration tech debt.
4. **Disposable Disks**:
   - The golden base image (`base_linux.qcow2`) is strictly read-only.
   - Sessions run on ephemeral `qcow2` COW overlays unlinked immediately upon session termination.

---

## 3. Implementation Roadmap & Current Status

| Stage | Name | Status | Key Deliverables |
| :--- | :--- | :---: | :--- |
| **Stage 1** | **Dual-Deck Analyst Cockpit** | **COMPLETED** | React 19 + Vite + Tailwind v4 + noVNC canvas + live causality DAG + event stream |
| **Stage 2** | **QEMU/KVM Session Controller** | **COMPLETED** | COW overlay creation, QEMU KVM runner, VNC WebSocket binding, timeout guardian |
| **Stage 3** | **In-Guest VirtIO Telemetry Tap** | **COMPLETED** | In-guest agent writing to `virtio-serial`, host UNIX domain socket reader, FastAPI SSE streamer |
| **Stage 4** | **Safe Network Simulation** | **COMPLETED** | Air-gapped user-net isolation (`restrict=on`), synthetic DNS/HTTP sinks, pure-Python PCAP parser, pcap download API |
| **Stage 5** | **Integrated Pipeline & Reports** | **COMPLETED** | Pre-detonation static pipeline + RAT decoders, causality correlator DAG, ATT&CK verdict, JSON/HTML reports |
| **Stage 6** | **Windows Guest Adapter** | **COMPLETED** | Clean-room CAPEv2 REST client, sample upload detonation API, modal UI, unified dev runner |

---

## 4. Repository Structure

```
MalVim/
├── AGENT.md                 # This file (AI Operations Manual)
├── docs/                    # Architectural specs and charters
│   ├── ARCHITECTURE.md      # 4 technical pillars and event schemas
│   ├── INSTRUCTIONS_FOR_AI.md# AI developer guidelines
│   ├── PROJECT_CHARTER.md   # Project scope and core tenets
│   ├── REFERENCE_FINDINGS.md# Clean-room architectural findings from refs/
│   └── ROADMAP.md           # Stage-by-stage implementation plan
├── backend/
│   └── app/
│       ├── analysis/        # Salvaged decoders (Remcos, AsyncRAT, Redline), YARA, syscall parser
│       ├── api/             # FastAPI REST endpoints & WebSocket hubs
│       ├── core/            # Configuration, SQLite WAL engine
│       └── hypervisor/      # QEMU / KVM process supervisor & qcow2 snapshot rollback
├── frontend/
│   ├── src/
│   │   ├── theme/           # tokens.css (dark forensic themes, WCAG AA tokens)
│   │   ├── deck/            # Dual-deck UI (noVNC canvas, DAG, event stream)
│   │   └── types/           # Telemetry and session contracts
├── guest/                   # Guest VM base image scripts & in-guest VirtIO agent
├── network/                 # FakeNet wildcard DNS & HTTP sinks, bridge scripts
└── refs/                    # Untracked reference textbooks (DO NOT EDIT OR COMMIT)
```

---

## 5. Development Commands

### Frontend
- **Install**: `cd frontend && npm install`
- **Dev Server**: `cd frontend && npm run dev`
- **Build**: `cd frontend && npm run build`
- **Type Check**: `cd frontend && npx tsc --noEmit`

### Backend
- **Run Backend**: `uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload`
