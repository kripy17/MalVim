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
- **Phase 15 (Milestone v1.4)**: Forensic Artifact & Report Export Wiring (Completed ✓)
  - Full browser download pipelines wired for technical JSON reports, standalone HTML dossiers, Wireshark PCAP captures, STIX 2.1 IOC bundles, IOC CSV spreadsheets, and defanged malware samples.
  - Interactive toast notifications and loading feedback in `ExportReportModal.tsx` and `DownloadSampleModal.tsx`.
  - Harmonized Cockpit and Report view props and transparent on-disk fallback for archived sessions.
- **Phase 16 (Milestone v1.5)**: Windows 10 In-Guest Telemetry & Memory Carving Live Validation (Completed ✓)
  - QEMU/KVM Windows 10 hypervisor flags verified (Q35, KVM acceleration, SMP 2 cores, 4096MB RAM, `virtio-serial-pci`, dynamic VNC/WS display allocation, anti-detection SMBIOS strings).
  - Sysmon XML event normalization (Event IDs 1, 3, 8/10, 11, 13, 22) and pe-sieve memory carving unit test suite (17/17 tests passing).
  - Parameterized Windows 10 live detonation dispatch (`--os windows_10 --sample samples/eicar.com`), COW overlay creation/unlinking, and SQLite `vault.db` session archival.
  - Frontend sample upload extension auto-mapping (`.exe`, `.dll`, `.sys`, `.bat`, `.ps1`, `.vbs`, `.msi`, `.com` -> `windows_10`) and dynamic microVM readiness status badge verified.
- **Phase 17 (Milestone v1.6)**: Headless Server-Side PDF Dossier Generation & Export Integration (Completed ✓)
  - Clean-room PDF dossier engine `backend/app/reporting/pdf_generator.py` with executive verdict banner, process causality hierarchy, MITRE ATT&CK mapping, network IOCs, and verdict provenance breakdown. Headless Chromium execution with pure-python ReportLab fallback.
  - FastAPI endpoint `@router.api_route("/{session_id}/report.pdf", methods=["GET", "HEAD"])` returning `FileResponse` with `application/pdf`, attachment header, and on-disk caching at `sessions_dir/{session_id}/report.pdf`.
  - `ExportReportModal.tsx` directly downloads the compiled server PDF with `window.print()` fallback on offline failure.

---

## Active Milestone: None (All Current Phases 1–17 Completed & Verified)
