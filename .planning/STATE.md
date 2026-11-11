# Project State

**Current Milestone**: v1.7 Master v1.0 Closure (Phase 18)  
**Current Phase**: Phase 18 (QMP Pause/Checkpoint/Restart, `usb-tablet`, Guest Shell, Sigma Engine, DoH/QUIC Block & JA3 Fingerprinting)  
**Status**: Completed ✓ (Ready for Phase 19: Phishing, Email & Complex File Harnesses)  
**Last Updated**: 2026-11-11  

## Summary
- **Milestone v1.1 (Clean-Room ANY.RUN Parity)**: Archived with 100% requirements verified, 181/181 backend tests passing, and 24/24 UI audit score.
- **Milestone v1.2 (Air-Gapped Standalone Production & Packaging)**: Archived with self-hosted fonts, single-port FastAPI SPA serving on port 8000, and `./scripts/dev.sh --prod`.
- **Milestone v1.3 (Multi-OS Detonation Engine & CLI Parameterization)**: Archived with parameterized CLI runner, preflight image validation, and live Alpine/Ubuntu detonations.
- **Milestone v1.4 (Live Forensic Artifact & Report Export Wiring)**:
  - **Export Report Modal (`EXP-01`)**: Wired real browser downloads for Technical JSON Report (`/report.json`), Standalone HTML Dossier (`/report.html?download=true`), Wireshark PCAP (`/capture.pcap`), MITRE ATT&CK STIX 2.1 (`/iocs/export?format=stix2`), IOCs CSV (`/iocs/export?format=csv`), Executive PDF (print window trigger), and Defanged Master Sample (`/sample`). Added floating toast notifications and loading state feedback.
  - **Download Sample Modal (`EXP-02`)**: Wired defanged malware sample download via `/api/v1/sessions/{id}/sample` with `.malware` extension, execute permissions stripped (0o644), confirmation safeguard, and infected password helper.
  - **View Synchronization & Disk Fallback (`EXP-03`)**: Added `sessionId` prop forwarding across `AnalystCockpit.tsx` and `ReportView.tsx`. Enhanced backend download endpoints in `sessions.py` to transparently fallback to on-disk session directories for archived detonations.
- **Milestone v1.5 (Windows 10 In-Guest Telemetry & Memory Carving Live Validation)**:
  - **Hypervisor Architecture (`WIN-01`)**: Verified Q35 machine type, KVM acceleration, SMP 2 cores, 4096MB RAM minimum, `virtio-serial-pci` IPC channel, dynamic VNC/WS display allocation, and Dell/AMI SMBIOS anti-evasion string injection in `backend/app/hypervisor/session_manager.py`.
  - **Sysmon & Memory Carving Unit Suite (`WIN-02`)**: Verified 17/17 tests passing in `backend/tests/test_win_agent.py` and `backend/tests/test_windows_provisioning.py` for Sysmon XML event normalization (IDs 1, 3, 8/10, 11, 13, 22) and pe-sieve memory carving.
  - **Live Windows 10 Detonation Execution (`WIN-03`)**: Executed live detonation of `samples/eicar.com` on `windows_10` microVM. Verified COW overlay lifecycle (created in 709ms, cleanly unlinked), QEMU PID 45978, zero lingering processes, and persistent SQLite archival in `~/.malvim/vault.db` (`session=sess_det_1a1c0a6cdbc`, `score=60`, `verdict=MALICIOUS`, `os_profile=windows_10`). Persisted evidence in `experiments/detonation_windows_10_20261109_141218.json`.
  - **Frontend Readiness & File Auto-Routing (`WIN-04`)**: Verified `SampleUploadModal.tsx` queries `/api/v1/system/profiles` for Windows 10 image presence (`12067.81 MB`), auto-detects Windows executables/scripts (`.exe`, `.dll`, `.sys`, `.bat`, `.ps1`, `.vbs`, `.msi`, `.com`), and presents pulsing green "Ready" status badge.
- **Milestone v1.6 (Headless Server-Side PDF Dossier Generation & Export Integration)**:
  - **PDF Generation Engine (`PDF-01`)**: Built clean-room PDF dossier engine `backend/app/reporting/pdf_generator.py` consuming `report.json` to compile executive forensic dossiers (Verdict banner with score/severity, Section 1 process tree & causality hierarchy, Section 2 MITRE ATT&CK mapping, Section 3 network IOCs & dropped artifact hashes, Section 4 deterministic verdict scoring provenance). Compiles headlessly via Chromium with pure-python ReportLab fallback.
  - **FastAPI Endpoint Wiring (`PDF-02`)**: Wired `@router.api_route("/{session_id}/report.pdf", methods=["GET", "HEAD"])` returning `FileResponse` with `application/pdf`, `Content-Disposition: attachment; filename="OpenWare_Dossier_{session_id}.pdf"`, and transparent session directory caching at `sessions_dir/{session_id}/report.pdf`.
  - **Frontend Export Integration (`PDF-03`)**: Updated `frontend/src/components/modals/ExportReportModal.tsx` to directly download server-compiled PDF via `/api/v1/sessions/${activeSessionId}/report.pdf`, with automatic fallback to `window.print()` if offline or unreachable.
  - **Verification Gate**:
    - `npm --prefix frontend run build` -> 0 TypeScript errors (built in 3.38s).
    - `pytest backend/tests/` -> 183/183 tests passed (100% pass across all 37 test modules in 13.42s).
    - `curl -sI http://127.0.0.1:8000/api/v1/sessions/{id}/report.pdf` -> HTTP 200 OK (`application/pdf`, 124KB `%PDF-1.4%`).
- **Milestone v1.7 (Master v1.0 Closure — Phase 18)**:
  - **Roadmap Sync**: Synchronized `docs/MASTER_ROADMAP.md` and reconciled Phases 1–27 across `.planning/{ROADMAP,PROJECT,REQUIREMENTS,STATE}.md`.
  - **Hypervisor Control & VirtIO Guest Shell (`CTRL-01..03`)**: Added `-usb -device usb-tablet`, `_send_qmp()`, `/pause`, `/resume`, `/checkpoint/save`, `/checkpoint/revert`, `/restart`, bidirectional `/exec` across `VirtioReader` + `guest/agent.py` + `guest/win_agent.py`, and `VncDeck` Screen/Terminal tabs + toolbar controls synced with `AnalystCockpit.tsx`.
  - **Detection Engine Expansions (`DET-01..02`)**: Implemented clean-room MIT YAML `SigmaEngine` + 6 starter rules integrated into `verdict.py` `score_breakdown`, GREASE-filtered TLS ClientHello JA3 extraction in `pcap_parser.py`, and DoH/DoT/QUIC + JA3 IDS/blind-spot rules across `dns_sink.py`, `ids_engine.py`, and `blind_spots.py`.
  - **Verification Gate**:
    - `frontend`: `(cd frontend && ./node_modules/.bin/tsc -b) && npm --prefix frontend run build` -> 0 errors (7.05s).
    - `backend`: `PYTHONPATH=backend .venv/bin/pytest backend/tests/ -v` -> 190/190 tests passed (41.11s).
    - Playwright (`1440×900`) & Cold Vault (`/report.json`, `/report.pdf` for `sess_det_1a1c07ff458` and `sess_det_1a1c0a6cdbc`) -> 200 OK, zero overflow (`scrollWidth=756 == clientWidth`), zero console/HTTP/WS errors.
