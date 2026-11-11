# OpenWare (MalVim)

## What This Is

OpenWare is a local-first, air-gapped malware analysis workbench built on Linux KVM/QEMU microVMs, Python FastAPI, and React 18/TypeScript. It provides instant snapshot branching, out-of-band VirtIO telemetry interception, synthetic network sinking (fake DNS/HTTP), and deterministic threat scoring with authentic provenance.

## Core Value

100% authentic local malware execution and forensic telemetry with zero external leaks, paired with high-density, professional visual analysis cockpits matching commercial sandboxes (ANY.RUN, Joe Sandbox). See [`docs/MASTER_ROADMAP.md`](../docs/MASTER_ROADMAP.md) for the complete 19-phase master architecture and engineering tracks.

## Current Milestone: v1.7 Master v1.0 Closure (Phase 18) — Completed ✓

Closed remaining Master Phases 10–11 gaps:
- QEMU `-device usb-tablet`, QMP `stop`/`cont`/`savevm`/`loadvm`/`system_reset` lifecycle, and bidirectional VirtIO guest shell (`/pause`, `/resume`, `/checkpoint/save`, `/checkpoint/revert`, `/restart`, `/exec`).
- `VncDeck` Screen vs. Terminal (Guest Shell) mode tabs, interactive Pause/Checkpoint/Reboot toolbar controls with clean Standby/Vault Replay disabled states and zero toolbar overflow.
- Native clean-room MIT YAML Sigma rule engine wired into `verdict.py` `score_breakdown`, JA3 TLS ClientHello fingerprinting in `pcap_parser.py`, and DoH/DoT/QUIC evasion detection in `dns_sink.py` / `ids_engine.py` / `blind_spots.py`.

## Requirements Ledger

### Validated (Phases 1–18)
- [x] **Phases 1–10**: QEMU KVM hypervisor controller, VirtIO tap, Windows Sysmon + `pe-sieve`, fake network sink, PCAP recorder, CAPA/FLOSS/RAT decoders, honeytokens, ransomware canaries, deterministic scoring, and OCR scrubber (`b1f996c`).
- [x] **Phase 11A–11E**: Modular routing, auto-collapsing Navigation Rail, interactive modal suite (`ExportReportModal`, `MitreMatrixModal`, `IocModal`, `DownloadSampleModal`, `RestartTaskModal`, `LicenseInfoModal`, `AdvancedProcessModal`), and persistent cockpit bottom bar.
- [x] **Phase 12 (Milestone v1.1 UI Parity — `27755a9`)**: **UI-01**..**UI-05** across all 5 primary views (`/welcome`, `/vault`, `/sandbox`, `/report`, `/tools/cyberchef`).
- [x] **Phase 13 (Milestone v1.2 Standalone Packaging — `76e3c25`)**: **PROD-01**..**PROD-03** air-gapped Fontsource bundling, single-port SPA serving on port 8000, and `./scripts/dev.sh --prod`.
- [x] **Phase 14 (Milestone v1.3 Multi-OS Engine — `2dd3e55`)**: **ENG-01**..**ENG-04** parameterized CLI runner (`scripts/execute_live_detonation.py`), guest image preflight checks, and live Alpine/Ubuntu detonations.
- [x] **Phase 15 (Milestone v1.4 Artifact Export — `c794c54`)**: **EXP-01**..**EXP-03** browser download dispatches for JSON, HTML, PCAP, STIX 2.1/CSV IOCs, and defanged `.malware` samples.
- [x] **Phase 16 (Milestone v1.5 Windows 10 Validation — `827503c`)**: **WIN-01**..**WIN-04** Q35/Hyper-V flags, Sysmon XML & pe-sieve suite, live Windows 10 `eicar.com` detonation, and file extension auto-mapping.
- [x] **Phase 17 (Milestone v1.6 – v1.6.2 PDF Dossier & De-Mock Closure — `51e61ea`, `6e5a242`)**: **PDF-01**..**PDF-03** server-side Chromium/ReportLab `report.pdf` compilation, cold Vault reconstruction hardening, complete modal/drawer/scrubber/tree de-mocking, layout parity, and 184/184 passing tests.
- [x] **Phase 18 (Milestone v1.7 Master v1.0 Closure)**:
  - [x] **CTRL-01**: QEMU `-usb -device usb-tablet`, QMP `_send_qmp()` helper, `pause`/`resume`/`save_checkpoint`/`revert_checkpoint`/`reboot`, and FastAPI control endpoints (`/pause`, `/resume`, `/checkpoint/save`, `/checkpoint/revert`, `/restart`).
  - [x] **CTRL-02**: Bidirectional VirtIO guest shell command execution in `guest/agent.py`, `guest/win_agent.py`, `VirtioReader`, `HypervisorSession.execute_guest_command()`, and `POST /api/v1/sessions/{id}/exec`.
  - [x] **CTRL-03**: `VncDeck` `[ Screen (noVNC) ]` / `[ Terminal (Guest Shell) ]` tabs and interactive VM toolbar controls with read-only Standby/Replay safeguards.
  - [x] **DET-01**: Native clean-room MIT YAML `SigmaEngine` + starter rule library wired into `verdict.py` `score_breakdown`.
  - [x] **DET-02**: Pure-Python TLS ClientHello JA3 fingerprinting in `pcap_parser.py` and DoH/DoT/QUIC + JA3 IDS rules (`SID 2024016`–`2024018`) in `dns_sink.py` / `ids_engine.py` / `blind_spots.py`.

### Planned (Phases 19–27)
- Tracked sequentially in `.planning/ROADMAP.md` mapped 1:1 to `docs/MASTER_ROADMAP.md` (Master Phases 12–19 and Cross-Cutting Tracks A–C).

### Out of Scope
- Cloud telemetry streaming or SaaS reliance (OpenWare remains 100% air-gapped and local-first).
- GPL licensed libraries (strictly clean-room MIT/BSD implementations).

## Constraints
- Zero regressions across existing backend FastAPI endpoints and `pytest backend/tests/` suite.
- Zero horizontal layout overflows on standard `1440×900` viewports.
- TypeScript strict compliance (`tsc --noEmit` & `vite build` compile with 0 errors).
