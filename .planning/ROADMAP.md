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

---

## Active Milestone: v1.3 Multi-OS Detonation Engine & CLI Parameterization

### Phase 14: Multi-OS Detonation Engine & Test Harness Parameterization
**Goal**: Parameterize live detonation CLI runner to orchestrate and verify live detonations across Alpine Linux, Ubuntu Linux, and Windows 10 base images.

- **Wave 1**: CLI Parameterization (`ENG-01`) - Implement `scripts/execute_live_detonation.py` with `--sample`, `--os`, `--timeout`, and `--headless`.
- **Wave 2**: Dynamic Preflight (`ENG-02`) - Validate `/dev/kvm` and OS base artifacts (`base_linux.qcow2`, `base_ubuntu.qcow2`, `base_win10.qcow2`).
- **Wave 3**: Multi-OS Execution (`ENG-03`) - Execute and verify live detonations for `linux_alpine` and `linux_ubuntu`.
- **Wave 4**: Artifact Generation (`ENG-04`) - Persist execution evidence to `experiments/detonation_<os>_<timestamp>.json`.
