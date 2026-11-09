# Project State

**Current Milestone**: v1.4 Live Forensic Artifact & Report Export Wiring  
**Current Phase**: Phase 15 (Forensic Artifact & Report Export Wiring)  
**Status**: Milestone v1.4 Executed & Verified ✓  
**Last Updated**: 2026-11-09  

## Summary
- **Milestone v1.1 (Clean-Room ANY.RUN Parity)**: Archived with 100% requirements verified, 181/181 backend tests passing, and 24/24 UI audit score.
- **Milestone v1.2 (Air-Gapped Standalone Production & Packaging)**: Archived with self-hosted fonts, single-port FastAPI SPA serving on port 8000, and `./scripts/dev.sh --prod`.
- **Milestone v1.3 (Multi-OS Detonation Engine & CLI Parameterization)**: Archived with parameterized CLI runner, preflight image validation, and live Alpine/Ubuntu detonations.
- **Milestone v1.4 (Live Forensic Artifact & Report Export Wiring)**:
  - **Export Report Modal (`EXP-01`)**: Wired real browser downloads for Technical JSON Report (`/report.json`), Standalone HTML Dossier (`/report.html?download=true`), Wireshark PCAP (`/capture.pcap`), MITRE ATT&CK STIX 2.1 (`/iocs/export?format=stix2`), IOCs CSV (`/iocs/export?format=csv`), Executive PDF (print window trigger), and Defanged Master Sample (`/sample`). Added floating toast notifications and loading state feedback.
  - **Download Sample Modal (`EXP-02`)**: Wired defanged malware sample download via `/api/v1/sessions/{id}/sample` with `.malware` extension, execute permissions stripped (0o644), confirmation safeguard, and infected password helper.
  - **View Synchronization & Disk Fallback (`EXP-03`)**: Added `sessionId` prop forwarding across `AnalystCockpit.tsx` and `ReportView.tsx`. Enhanced backend download endpoints in `sessions.py` to transparently fallback to on-disk session directories for archived detonations.
  - **Verification Gate**:
    - `npm --prefix frontend run build` -> 0 TypeScript errors (built in 2.27s).
    - `pytest backend/tests/` -> 181/181 tests passed.
    - Live curl matrix on all download endpoints returned HTTP 200 OK.
