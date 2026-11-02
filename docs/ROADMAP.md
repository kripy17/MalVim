# MalVim Implementation Roadmap

This roadmap breaks down the construction of **MalVim** into self-contained, testable phases. Each phase provides a working, demonstrable milestone.

---

```mermaid
flowchart LR
    M1["Stage 1: Dual-Deck UI\n(noVNC + Live DAG Layout)"] --> M2["Stage 2: Hypervisor Controller\n(QEMU/KVM + COW Snapshots)"]
    M2 --> M3["Stage 3: Out-of-Band Telemetry\n(VirtIO Serial + Event Streaming)"]
    M3 --> M4["Stage 4: Safe Network Sink\n(Fake DNS/HTTP + PCAP)"]
    M4 --> M5["Stage 5: Integrated Pipeline\n(Static Decoders + Reports)"]
    M5 --> M6["Stage 6: Windows Engine\n(CAPEv2 Adapter Model)"]
```

---

## Stage 1: Dual-Deck Analyst Cockpit (UI & Protocol Scaffolding)
- [x] Initialize frontend with **React 19, Vite, and Tailwind CSS**.
- [x] Incorporate MalVim's dark forensic tokens (`frontend/src/theme/tokens.css`).
- [x] Implement `noVNC` Canvas component using standard RFB-over-WebSocket client.
- [x] Build side-by-side Dual Deck:
  - **Left Deck**: VNC viewport, session timer (`02:00`), `+60s` button, screenshot button, terminate button.
  - **Right Deck**: Live parent-child process tree (SVG / HTML5 DAG), live event timeline feed, ATT&CK badges.
- [x] Create mock WebSocket server to verify sub-50ms rendering and event feed reactivity.

## Stage 2: Hypervisor Session Controller (QEMU/KVM)
- [x] Create `backend/app/hypervisor/session_manager.py`.
- [x] Implement instant snapshot branching:
  - Maintain base image `guest/images/base_linux.qcow2` as read-only.
  - Fast-create session overlay: `qemu-img create -f qcow2 -b base.qcow2 overlay.qcow2`.
- [x] Implement QEMU process execution using `asyncio.subprocess`:
  - KVM hardware acceleration (`-enable-kvm -m 2G -smp 2`).
  - Native VNC with WebSocket enabled (`-vnc 127.0.0.1:{vnc_port},websocket={ws_port}`).
  - Virtual serial port configuration for the guest agent.
- [x] Implement session timeout guardian and cleanup routines (`terminate_session` unlinks overlay and terminates QEMU process cleanly).

## Stage 3: In-Guest Telemetry Tap (VirtIO Serial Engine)
- [x] Build minimal, reproducible Linux guest image (`guest/build_image.sh` using Alpine or minimal Debian Desktop).
- [x] Author lightweight in-guest monitor daemon (`guest/agent.py`):
  - Captures process spawns (`execve`, `clone`), file writes, and network connection attempts.
  - Formats events into MalVim JSON protocol.
  - Writes directly to `/dev/virtio-ports/malvim.agent`.
- [x] Host-side VirtIO socket reader:
  - Listens on UNIX domain socket `/tmp/sessions/{id}/agent.sock`.
  - Deserializes events and feeds MalVim's live SSE stream to the React UI.

## Stage 4: Isolated Network Simulation & PCAP Capture
- [x] Create isolated Linux bridge interface (`br_malvim`) and rootless QEMU user-mode network (`restrict=on`).
- [x] Implement lightweight fake network sink:
  - Synthetic DNS resolver (`DnsSink`): Returns local gateway IP for all queries via async UDP.
  - Synthetic HTTP/HTTPS sink (`HttpSink`): Responds with dummy 200 OK payloads and dynamic TLS context.
- [x] Host-side network recorder:
  - Zero-privilege QEMU filter dump recording session PCAP (`capture.pcap`).
  - Zero-dependency pure-Python libpcap binary parser (`pcap_parser.py`).
  - REST endpoints for PCAP download and network sink JSON retrieval.

## Stage 5: Integrated Pipeline & Forensic Reports
- [x] Integrate salvaged static RAT decoders (Remcos, AsyncRAT, RedLine, Cobalt Strike, Agent Tesla) for pre-detonation configuration extraction.
- [x] Implement timeline correlation: associate network packet timestamps with specific process PIDs into hierarchical `ProcessNode` DAG.
- [x] Implement ATT&CK matrix tagging, threat score weighting, and authoritative verdicts (CLEAN, SUSPICIOUS, MALICIOUS).
- [x] Export comprehensive JSON (`report.json`) and zero-CDN dark forensic HTML (`report.html`) report bundle.
- [x] Expose REST endpoints: `/verdict`, `/process-tree`, `/report`, `/report.html`.
- [x] Update frontend `useTelemetryFeed` hook to consume live SSE feed with demo fallback.

## Stage 6: Windows Guest Adapter & Full Workbench Polish
- [x] Design clean-room CAPEv2 engine adapter (`CapeV2Adapter`):
  - Forward Windows binaries to external CAPEv2 instance or fallback to offline synthetic report.
  - Map external CAPEv2 reports back into MalVim's native `GuestEvent`, `NetworkSinkEntry`, and `VerdictSummary` schemas.
- [x] Sample Detonation API:
  - `POST /api/v1/sessions/detonate` multipart upload with automatic pre-detonation static analysis and VM staging.
- [x] Frontend Sample Detonation Modal:
  - Drag-and-drop file upload zone in `SampleUploadModal.tsx` and "Detonate" action in `TopBar.tsx`.
- [x] Unified Local Development Runner:
  - `scripts/dev.sh` concurrent launcher for FastAPI + Vite with clean signal trapping.
  - Root `package.json` scripts (`npm run dev`, `npm test`, `npm run build`).
