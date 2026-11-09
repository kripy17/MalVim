# OpenWare (MalVim)

## What This Is

OpenWare is a local-first, air-gapped malware analysis workbench built on Linux KVM/QEMU microVMs, Python FastAPI, and React 18/TypeScript. It provides instant snapshot branching, out-of-band VirtIO telemetry interception, synthetic network sinking (fake DNS/HTTP), and deterministic threat scoring with authentic provenance.

## Core Value

100% authentic local malware execution and forensic telemetry with zero external leaks, paired with high-density, professional visual analysis cockpits matching commercial sandboxes (ANY.RUN, Joe Sandbox).

## Current Milestone: v1.1 UI Parity & Forensic Polish

Achieve 1:1 visual and functional parity with the reference prototype at `experiments/anyrun_recreation/anyrun_full_clone.html` across all 5 views (`/welcome`, `/vault`, `/sandbox`, `/report`, `/tools/cyberchef`).

## Requirements

### Validated
- [x] Phases 1–10: QEMU KVM hypervisor controller, VirtIO tap, fake network sink, PCAP recorder, deterministic scoring, and OCR scrubber.
- [x] Phase 11A–11E: Modular routing, auto-collapsing Navigation Rail, interactive modal suite (`ExportReportModal`, `MitreMatrixModal`, `IocModal`, `DownloadSampleModal`, `RestartTaskModal`, `LicenseInfoModal`, `AdvancedProcessModal`), and persistent cockpit bottom bar.
- [x] 181 passing backend tests in `pytest backend/tests/`.

### Active (Milestone v1.1 UI Parity)
- [ ] **UI-01**: `/welcome` Welcome Dashboard visual alignment with world map overlay, microVM readiness matrix, and quick detonation dropzone.
- [ ] **UI-02**: `/vault` Threat Vault desktop snapshot thumbnails, hover popovers, and filtered telemetry feeds.
- [ ] **UI-03**: `/sandbox` Analyst Cockpit right-deck layout, compact 26px process tree rows, non-overflowing circular score gauge, and interactive modal dialogs.
- [ ] **UI-04**: `/report` Forensic Dossier executive summary, IOC export bundle, and ATT&CK matrix visualization.
- [ ] **UI-05**: `/tools/cyberchef` CyberChef Deobfuscation Studio 4-column layout with seamless stager payload handoff.

### Out of Scope
- Cloud telemetry streaming or SaaS reliance (OpenWare remains 100% air-gapped and local-first).
- GPL licensed libraries (strictly MIT/BSD clean-room implementations).

## Constraints
- Zero regressions in existing backend FastAPI endpoints and 181 pytest tests.
- Zero horizontal layout overflows on standard 1440x900 viewports.
- TypeScript strict compliance (`npm run build` must compile with 0 errors).
