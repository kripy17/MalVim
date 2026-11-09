# OpenWare Project Roadmap

## Completed Milestones
- **Phases 1–10**: Core Hypervisor, VirtIO Telemetry, Sinks, PCAP, Scrubber OCR & Provenance (Completed)
- **Phase 11**: Modular Multi-View Routing, Navigation Rail & Cockpit Layout Stabilization (Completed)
- **Phase 12 (Milestone v1.1)**: Full Visual & Functional Parity Alignment (Completed ✓)
  - All 5 views (`/welcome`, `/vault`, `/sandbox`, `/report`, `/tools/cyberchef`) aligned 1:1 with ANY.RUN blueprint.
  - Zero-mock purge, real dynamic samples (`crypto_miner_sim.sh`, `credential_stealer.sh`), and real `vault.db` rehydration.
  - 181/181 backend tests passing; 24/24 UI audit score.
- **Phase 13 (Milestone v1.2)**: Air-Gapped Standalone Production & Packaging (Completed ✓)
  - Air-gapped self-hosted fonts (`@fontsource/*`) with zero CDN leaks.
  - Unified single-port FastAPI serving on port 8000 (`/assets` static mount + client-side SPA fallback).
  - Standalone production launcher `./scripts/dev.sh --prod`.
- **Phase 14 (Milestone v1.3)**: Multi-OS Detonation Engine & Test Harness Parameterization (Completed ✓)
  - Parameterized CLI runner `scripts/execute_live_detonation.py` with multi-OS support.
  - Dynamic base image preflight validation (`base_linux.qcow2`, `base_ubuntu.qcow2`, `base_win10.qcow2`, `cidata_ubuntu.iso`).
  - Live execution validation on Alpine Linux and Ubuntu 24.04 microVMs.
  - JSON execution evidence generated in `experiments/detonation_<os>_<timestamp>.json`.

---

## Active Milestone: v1.4 Live Forensic Artifact & Report Export Wiring

### Phase 15: Forensic Artifact & Report Export Wiring
**Goal**: Wire real download pipelines for technical reports (JSON, HTML), network captures (PCAP), threat intelligence bundles (STIX 2.1, CSV), and defanged malware samples with modal visual feedback.

- **Wave 1**: Export Report Modal Wiring (`EXP-01`) - Full browser download dispatch for JSON, HTML, PCAP, STIX 2.1, CSV, and defanged sample with active toast notifications.
- **Wave 2**: Sample Download Modal Wiring (`EXP-02`) - Defanged malware download through `/api/v1/sessions/{id}/sample` upon analyst confirmation.
- **Wave 3**: View Synchronization & Offline Fallback (`EXP-03`) - Harmonize Cockpit and Report views with active `sessionId` prop propagation and disk fallback for archived sessions.
