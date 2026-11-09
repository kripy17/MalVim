# OpenWare Project Roadmap

## Completed Milestones
- **Phases 1–10**: Core Hypervisor, VirtIO Telemetry, Sinks, PCAP, Scrubber OCR & Provenance (Completed)
- **Phase 11**: Modular Multi-View Routing, Navigation Rail & Cockpit Layout Stabilization (Completed)
- **Phase 12 (Milestone v1.1)**: Full Visual & Functional Parity Alignment (Completed ✓)
  - All 5 views (`/welcome`, `/vault`, `/sandbox`, `/report`, `/tools/cyberchef`) aligned 1:1 with ANY.RUN blueprint.
  - Zero-mock purge, real dynamic samples (`crypto_miner_sim.sh`, `credential_stealer.sh`), and real `vault.db` rehydration.
  - 181/181 backend tests passing; 24/24 UI audit score.

---

## Active Milestone: v1.2 Air-Gapped Standalone Production & Packaging

### Phase 13: Offline Standalone Gateway & Air-Gap Packaging
**Goal**: Package OpenWare as a self-contained, air-gapped forensic appliance with zero external CDN dependencies and unified single-port FastAPI serving.

- **Wave 1**: Air-Gap Font Self-Hosting (PROD-01) - Bundle `@fontsource/ibm-plex-sans`, `@fontsource/ibm-plex-mono`, `@fontsource/jetbrains-mono` locally.
- **Wave 2**: Single-Port Production Gateway (PROD-02) - FastAPI static mount and client-side SPA fallback for `frontend/dist` on port 8000.
- **Wave 3**: Standalone Production Launcher (PROD-03) - `scripts/dev.sh --prod` build and unified headless launch.
- **Wave 4**: Verification & Hygiene Audit - Single-port HTTP/SPA curl matrix, 181/181 pytest suite, and git clean commit.
