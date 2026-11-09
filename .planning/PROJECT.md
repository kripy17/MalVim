# OpenWare (MalVim)

## What This Is

OpenWare is a local-first, air-gapped malware analysis workbench built on Linux KVM/QEMU microVMs, Python FastAPI, and React 18/TypeScript. It provides instant snapshot branching, out-of-band VirtIO telemetry interception, synthetic network sinking (fake DNS/HTTP), and deterministic threat scoring with authentic provenance.

## Core Value

100% authentic local malware execution and forensic telemetry with zero external leaks, paired with high-density, professional visual analysis cockpits matching commercial sandboxes (ANY.RUN, Joe Sandbox).

## Current Milestone: v1.4 Live Forensic Artifact & Report Export Wiring

Deliver authentic browser file download pipelines for forensic reports (JSON, HTML), network captures (PCAP), threat intelligence bundles (STIX 2.1, CSV), and defanged malware samples with execution bits stripped.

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
- [x] 181 passing backend tests in `pytest backend/tests/`.

### Active (Milestone v1.4 Artifact & Report Export Wiring)
- [x] **EXP-01**: `ExportReportModal.tsx` real download dispatches: JSON Report, HTML Dossier, Wireshark PCAP, STIX 2.1 / IOCs, Executive PDF, and defanged master sample with visual toast/spinner feedback.
- [x] **EXP-02**: `DownloadSampleModal.tsx` real defanged malware sample download via `/api/v1/sessions/{id}/sample` upon confirmation.
- [x] **EXP-03**: Cockpit and Report view synchronization: active `sessionId` correctly passed to export and download modals, with direct download endpoints fallback for offline session directories.

### Out of Scope
- Cloud telemetry streaming or SaaS reliance (OpenWare remains 100% air-gapped and local-first).
- GPL licensed libraries (strictly MIT/BSD clean-room implementations).

## Constraints
- Zero regressions in existing backend FastAPI endpoints and 181 pytest tests.
- Zero horizontal layout overflows on standard 1440x900 viewports.
- TypeScript strict compliance (`npm run build` must compile with 0 errors).
