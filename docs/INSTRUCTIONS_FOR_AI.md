# Instructions for AI Coding Assistants (MalVim Project)

Welcome to the **MalVim** codebase. This document outlines mandatory architectural principles, licensing boundaries, and execution rules that all AI assistants working on this repository must strictly obey.

---

## 1. Mandatory Reading Before Any Code Changes

Before suggesting architecture changes or authoring code, you **MUST** read and understand these core documents:
1. [`docs/PROJECT_CHARTER.md`](PROJECT_CHARTER.md) — The mission, philosophy, what MalVim IS vs IS NOT, and core tenets.
2. [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) — The 4 technical pillars, lifecycle state machine, and threat model.
3. [`docs/ROADMAP.md`](ROADMAP.md) — The staged implementation sequence (Stage 1 through Stage 6).
4. [`docs/REFERENCE_FINDINGS.md`](REFERENCE_FINDINGS.md) — Architectural analysis of CAPEv2, Cuckoo3, DRAKVUF, FakeNet-NG, and noVNC.

---

## 2. Non-Negotiable Engineering Rules

### Rule A: Clean-Room Implementation & Licensing Integrity
- MalVim is licensed under the permissive **MIT License**.
- The `refs/` directory contains cloned reference repositories (`CAPEv2`, `cuckoo3`, `drakvuf-sandbox`, `flare-fakenet-ng`, `noVNC`) that use copyleft or restrictive licenses (GPLv3, EUPL, MPL).
- **CRITICAL CONSTRAINTS**:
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
1. **Static RAT Decoders**: Located in `backend/app/analysis/decoders/` (Remcos, AsyncRAT, RedLine, Cobalt Strike, Agent Tesla).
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
│   │   ├── theme/           # CSS variables & dark forensic tokens (tokens.css)
│   │   └── deck/            # Dual-deck UI (noVNC Canvas on left, live DAG on right)
├── guest/                   # Guest VM base image builder & lightweight in-guest agent
├── network/                 # FakeNet simulation scripts & isolated bridge config
├── docs/                    # Architectural specs, roadmaps, and guidelines
└── refs/                    # Untracked reference study repos (DO NOT EDIT OR COMMIT)
```

---

## 4. Current Milestone: Stage 1 (Dual-Deck Analyst Cockpit)

When starting a new session on MalVim, your immediate objective is **Stage 1**:
1. **Scaffold Frontend**: Initialize `frontend/` with Vite, React 19, and Tailwind CSS.
2. **Theme Integration**: Wire `frontend/src/theme/tokens.css` into the application.
3. **Dual-Deck Layout**:
   - **Left Deck**: An interactive canvas mounting `noVNC` (`@novnc/novnc` or RFB client) with session countdown timer, `+60s` extend button, and terminate action.
   - **Right Deck**: A live-updating parent-child process tree (causality DAG) and chronological event stream.
4. **Mock Feed**: Provide a mock WebSocket feed emitting realistic process and network events so the dual-deck responsiveness can be tested in isolation.
