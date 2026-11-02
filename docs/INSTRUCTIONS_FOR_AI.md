# Instructions for AI Coding Assistants (MalVim Project)

Welcome to the **MalVim** codebase. This document outlines mandatory architectural principles, licensing boundaries, and execution rules that all AI assistants working on this repository must strictly obey.

---

## 1. Project Mission & Identity

**MalVim** (Malware Virtual Machine) is an interactive, browser-based malware analysis workbench inspired by ANY.RUN. It enables security analysts to safely execute suspicious binaries and scripts inside disposable QEMU/KVM virtual machines, interact with the guest desktop live via HTML5 noVNC, and observe real-time process causality DAGs and network telemetry.

---

## 2. Non-Negotiable Engineering Rules

### Rule A: Clean-Room Implementation & Licensing Integrity
- MalVim is licensed under the permissive **MIT License**.
- The `refs/` directory contains cloned reference repositories (`CAPEv2`, `cuckoo3`, `drakvuf-sandbox`, `flare-fakenet-ng`, `noVNC`) that use copyleft or restrictive licenses (GPLv3, EUPL, MPL).
- **CRITICAL CONSTRAINT**:
  - **NEVER** copy-paste code from `refs/`.
  - **NEVER** adopt or borrow internal variable names, class names, function signatures, or table schemas from the reference projects.
  - Use `refs/` strictly as an architectural textbook to understand technical protocols (QEMU CLI parameters, RFB canvas rendering, VirtIO serial sockets).
  - All MalVim code must be original, clean-room software designed specifically for MalVim.

### Rule B: No Mocked Data Disguised as Real Telemetry
- Never inject fake synthetic findings into production pipelines to simulate functionality.
- Every event emitted must have an authentic source (e.g. `source: "virtio_agent"`, `source: "static_decoder"`).
- In UI stages where backend connectivity is still being constructed, use explicit `mock_data` toggles that are clearly documented.

### Rule C: Reuse Salvaged Modules
Do not re-invent modules that have already been salvaged from the OutPost foundation:
1. **Static RAT Decoders**: Located in `backend/app/analysis/decoders/` (Remcos, AsyncRAT, RedLine, Cobalt Strike).
2. **Syscall Parser Logic**: Located in `backend/app/analysis/syscall_parser.py` (Translates low-level Linux syscalls into high-level process/file/net events).
3. **Forensic UI Styling**: Located in `frontend/src/theme/tokens.css` (Dark forensic theme, WCAG AA contrast tokens).

---

## 3. Directory Layout & Key Responsibilities

```
MalVim/
├── backend/
│   ├── app/
│   │   ├── analysis/        # Salvaged RAT decoders, YARA rules & syscall parser
│   │   ├── api/             # FastAPI REST endpoints & WebSocket hubs
│   │   ├── core/            # Configuration, database engine (SQLite WAL), security
│   │   └── hypervisor/      # QEMU / KVM process supervisor & qcow2 snapshot rollback
├── frontend/
│   ├── src/
│   │   ├── theme/           # CSS variables & dark forensic tokens
│   │   └── deck/            # Dual-deck UI (noVNC Canvas on left, live DAG on right)
├── guest/                   # Guest VM base image builder & lightweight in-guest agent
├── network/                 # FakeNet simulation scripts & isolated bridge config
├── docs/                    # Architectural specs, roadmaps, and guidelines
└── refs/                    # Untracked reference study repos (DO NOT EDIT OR COMMIT)
```

---

## 4. Immediate Next Step (Stage 1)

When resuming development in a new session, proceed directly to **Stage 1: Dual-Deck Analyst Cockpit**:
1. Initialize the frontend at `frontend/` using Vite + React 19 + Tailwind CSS.
2. Import the forensic theme variables from `frontend/src/theme/tokens.css`.
3. Construct the dual-deck workspace layout:
   - **Left Deck**: An interactive canvas mounting `noVNC` (`@novnc/novnc` or RFB client) with session countdown timer, `+60s` extend button, and terminate action.
   - **Right Deck**: A live-updating parent-child process tree (causality DAG) and chronological event stream.
4. Establish an SSE/WebSocket contract between `frontend/` and `backend/`.
