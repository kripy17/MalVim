# OpenWare (MalVim)

## What This Is

OpenWare is a local-first, air-gapped malware analysis workbench built on Linux KVM/QEMU microVMs, Python FastAPI, and React 18/TypeScript. It provides instant snapshot branching, out-of-band VirtIO telemetry interception, synthetic network sinking (fake DNS/HTTP), and deterministic threat scoring with authentic provenance.

## Core Value

100% authentic local malware execution and forensic telemetry with zero external leaks, paired with high-density, professional visual analysis cockpits matching commercial sandboxes (ANY.RUN, Joe Sandbox).

## Current Milestone: v1.6 Headless Server-Side PDF Dossier Generation & Export Integration (Archived ✓)

Deliver an air-gapped server-side PDF dossier compilation engine (`report.pdf`), FastAPI endpoint wiring (`GET /api/v1/sessions/{session_id}/report.pdf`), on-disk caching, and frontend modal export integration.

## Requirements

### Validated
- [x] Phases 1–10: QEMU KVM hypervisor controller, VirtIO tap, fake network sink, PCAP recorder, deterministic scoring, and OCR scrubber.
- [x] Phase 11A–11E: Modular routing, auto-collapsing Navigation Rail, interactive modal suite (`ExportReportModal`, `MitreMatrixModal`, `IocModal`, `DownloadSampleModal`, `RestartTaskModal`, `LicenseInfoModal`, `AdvancedProcessModal`), and persistent cockpit bottom bar.
- [x] Phase 12 (Milestone v1.1 UI Parity):
  - [x] **UI-01**: `/welcome` Welcome Dashboard visual alignment with world map overlay, microVM readiness matrix, and quick detonation dropzone.
  - [x] **UI-02**: `/vault` Threat Vault desktop snapshot thumbnails, hover popovers, and filtered telemetry feeds.
  - [x] **UI-03**: `/sandbox` Analyst Cockpit right-deck layout, compact 26px process tree rows, non-overflowing circular score gauge, and interactive modal dialogs.
  - [x] **UI-04**: `/report` Forensic Dossier executive summary, IOC export bundle, and ATT&CK matrix visualization.
  - [x] **UI-05**: `/tools/cyberchef` CyberChef Deobfuscation Studio 4-column layout with seamless stager payload handoff.
- [x] Phase 13 (Milestone v1.2 Standalone Packaging):
  - [x] **PROD-01**: Air-gapped self-hosted fonts (`@fontsource/ibm-plex-sans`, `@fontsource/ibm-plex-mono`, `@fontsource/jetbrains-mono`) with 0 external Google Fonts CDN links.
  - [x] **PROD-02**: FastAPI single-port SPA serving on port 8000 (`/assets` static mount + `/{full_path:path}` client-side fallback to `frontend/dist/index.html`).
  - [x] **PROD-03**: `scripts/dev.sh --prod` standalone production launcher (builds Vite frontend bundle and starts single-port Uvicorn gateway).
- [x] Phase 14 (Milestone v1.3 Multi-OS Engine):
  - [x] **ENG-01**: Parameterized CLI runner `scripts/execute_live_detonation.py` with `--sample`, `--os`, `--timeout`, and `--headless` flags.
  - [x] **ENG-02**: Dynamic preflight validation for guest base image artifacts (`base_linux.qcow2`, `base_ubuntu.qcow2`, `base_win10.qcow2`).
  - [x] **ENG-03**: Multi-OS live detonation execution, clean COW unlinking, and SQLite `vault.db` session persistence verified for Alpine and Ubuntu.
  - [x] **ENG-04**: Structured JSON reporting artifacts persisted in `experiments/detonation_<os>_<timestamp>.json`.
- [x] Phase 15 (Milestone v1.4 Artifact & Report Export Wiring):
  - [x] **EXP-01**: `ExportReportModal.tsx` real browser download dispatches for JSON Report, HTML Dossier, Wireshark PCAP, STIX 2.1 / IOCs, Executive PDF, and defanged master sample with visual toast/spinner feedback.
  - [x] **EXP-02**: `DownloadSampleModal.tsx` real defanged malware sample download via `/api/v1/sessions/{id}/sample` upon confirmation.
  - [x] **EXP-03**: Cockpit and Report view synchronization: active `sessionId` correctly passed to export and download modals, with direct download endpoints fallback for offline session directories.
- [x] Phase 16 (Milestone v1.5 Windows 10 Telemetry & Memory Carving Live Validation):
  - [x] **WIN-01**: Windows 10 QEMU/KVM hypervisor flags verified (Q35 chipset, SMP 2 cores, 4096MB RAM, `virtio-serial-pci` IPC channel, dynamic VNC/WS display allocation, Dell/AMI SMBIOS string injection).
  - [x] **WIN-02**: Sysmon XML event normalization (Event IDs 1, 3, 8/10, 11, 13, 22) and pe-sieve memory carving unit test suite (17/17 tests passing).
  - [x] **WIN-03**: Parameterized Windows 10 live detonation dispatch (`--os windows_10 --sample samples/eicar.com`), COW overlay creation/unlinking, and SQLite `vault.db` session archival.
  - [x] **WIN-04**: Frontend sample upload extension auto-mapping (`.exe`, `.dll`, `.sys`, `.bat`, `.ps1`, `.vbs`, `.msi`, `.com` -> `windows_10`) and dynamic microVM readiness status badge verified.
- [x] Phase 17 (Milestone v1.6 Headless Server-Side PDF Dossier Generation):
  - [x] **PDF-01**: Clean-room PDF dossier engine `backend/app/reporting/pdf_generator.py` with executive verdict banner, process causality hierarchy, MITRE ATT&CK mapping, network IOCs, and verdict provenance breakdown. Headless Chromium execution with pure-python ReportLab fallback.
  - [x] **PDF-02**: FastAPI endpoint `@router.api_route("/{session_id}/report.pdf", methods=["GET", "HEAD"])` returning `FileResponse` with `application/pdf`, attachment header, and on-disk caching at `sessions_dir/{session_id}/report.pdf`.
  - [x] **PDF-03**: `ExportReportModal.tsx` directly downloads the compiled server PDF with `window.print()` fallback on offline failure.
- [x] 183 passing backend tests in `pytest backend/tests/`.

### Active
- None (All milestones v1.1 through v1.6 validated).

### Out of Scope
- Cloud telemetry streaming or SaaS reliance (OpenWare remains 100% air-gapped and local-first).
- GPL licensed libraries (strictly MIT/BSD clean-room implementations).

## Constraints
- Zero regressions in existing backend FastAPI endpoints and 181 pytest tests.
- Zero horizontal layout overflows on standard 1440x900 viewports.
- TypeScript strict compliance (`npm run build` must compile with 0 errors).
