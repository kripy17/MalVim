# Requirements: OpenWare Milestones v1.1 – v1.7 (Phases 12–18)

**Updated:** 2026-11-11  
**Master Reference:** [`docs/MASTER_ROADMAP.md`](../docs/MASTER_ROADMAP.md)  
**Core Value:** 100% authentic local malware execution and forensic telemetry with clean-room MIT compliance, air-gapped standalone packaging, multi-OS detonation execution, genuine forensic artifact export, validated Windows 10 Sysmon/pe-sieve hypervisor integration, server-side executive PDF dossier compilation, and complete Master v1.0 hypervisor control & detection closure.

## Milestone v1.1 Requirements (UI Parity - Validated)

### 1. Navigation & Shell Layout
- [x] **SHELL-01**: Route-aware Navigation Rail collapses to 56px on `/sandbox`, `/vault`, `/tools/cyberchef` and expands to 210px on `/welcome`, `/report`.
- [x] **SHELL-02**: Persistent Cockpit Bottom Bar with clickable `SYS` license modal and Threat Provenance popover.

### 2. Welcome View (`/welcome`)
- [x] **WEL-01**: MicroVM Readiness Matrix displays Linux Alpine, Ubuntu, and Windows 10/11 hypervisor status.
- [x] **WEL-02**: World Map SVG / cyber grid backdrop with live telemetry counter strip.
- [x] **WEL-03**: Drag-and-drop sample detonation upload card with configuration presets.

### 3. Threat Vault View (`/vault`)
- [x] **VAULT-01**: Submissions table with desktop snapshot preview thumbnails.
- [x] **VAULT-02**: Hover preview popovers showing rendered detonation desktop screen.
- [x] **VAULT-03**: Filter tabs (All, Malicious, Suspicious, Benign) and quick search.

### 4. Interactive Cockpit View (`/sandbox`)
- [x] **COCKPIT-01**: Dual-deck resizable splitter (left 52% / right 48%) without horizontal overflow.
- [x] **COCKPIT-02**: 6 header action buttons sit horizontally on a single line (`flex-nowrap`).
- [x] **COCKPIT-03**: Lower-left horizontal telemetry deck (NETWORK HTTP/DNS, DROPPED FILES, DEBUG LOGS).
- [x] **COCKPIT-04**: Compact 26px process tree rows (`.tree-row`, `.tree-pid-badge`, `.tree-proc-name`, `.tree-counters`).
- [x] **COCKPIT-05**: Process Details Drawer with score gauge (right margin >= 24px) and trigger breakdown.
- [x] **COCKPIT-06**: All 7 interactive modals wired and functional (`ExportReportModal`, `MitreMatrixModal`, `IocModal`, `DownloadSampleModal`, `RestartTaskModal`, `LicenseInfoModal`, `AdvancedProcessModal`).

### 5. CyberChef Studio View (`/tools/cyberchef`)
- [x] **CHEF-01**: 4-column studio layout (Operations, Recipe, Input, Output).
- [x] **CHEF-02**: In-flight payload injection from Process Details Drawer ("Send to CyberChef").
- [x] **CHEF-03**: Zero WebSocket interruption when navigating to and from the studio.

### 6. Forensic Dossier Report View (`/report`)
- [x] **REP-01**: Dark forensic dossier header with authentic sample metadata and sha256 hashes.
- [x] **REP-02**: Mathematical score breakdown (100/100 Malicious) with itemized provenance.
- [x] **REP-03**: ATT&CK technique matrix and network IOC export table.

## Milestone v1.2 Requirements (Air-Gapped Standalone Production & Packaging - Validated)

### 7. Standalone Production & Air-Gap Hardening
- [x] **PROD-01**: Self-hosted web fonts via Fontsource packages (`@fontsource/ibm-plex-sans`, `@fontsource/ibm-plex-mono`, `@fontsource/jetbrains-mono`) with 0 external Google Fonts CDN links.
- [x] **PROD-02**: FastAPI unified single-port SPA serving on port 8000 (`/assets` static mount + client-side routing fallback `/{full_path:path}`).
- [x] **PROD-03**: `scripts/dev.sh --prod` production launcher flag for single-port air-gapped run.

## Milestone v1.3 Requirements (Multi-OS Detonation Engine & CLI Parameterization - Validated)

### 8. Multi-OS Engine & CLI Parameterization
- [x] **ENG-01**: Parameterized CLI runner `scripts/execute_live_detonation.py` with `--sample`, `--os`, `--timeout`, and `--headless` flags.
- [x] **ENG-02**: Dynamic preflight validation for guest base image artifacts (`base_linux.qcow2`, `base_ubuntu.qcow2`, `base_win10.qcow2`).
- [x] **ENG-03**: Multi-OS live detonation execution, clean COW unlinking, and SQLite `vault.db` session persistence verified for Alpine and Ubuntu.
- [x] **ENG-04**: Structured JSON reporting artifacts persisted in `experiments/detonation_<os>_<timestamp>.json`.

## Milestone v1.4 Requirements (Live Forensic Artifact & Report Export Wiring - Validated)

### 9. Forensic Artifact & Report Export Wiring
- [x] **EXP-01**: `ExportReportModal.tsx` real browser download dispatch for JSON Report, HTML Dossier, Wireshark PCAP, STIX 2.1 / IOCs, Executive PDF, and defanged master sample with visual feedback.
- [x] **EXP-02**: `DownloadSampleModal.tsx` real defanged malware sample download via `/api/v1/sessions/{id}/sample` upon confirmation.
- [x] **EXP-03**: Cockpit and Report view synchronization: active `sessionId` correctly passed to export and download modals, with direct download endpoints fallback for offline session directories.

## Milestone v1.5 Requirements (Windows 10 Telemetry & Memory Carving Live Validation - Validated)

### 10. Windows 10 In-Guest Telemetry & Memory Carving Live Validation
- [x] **WIN-01**: QEMU/KVM Windows 10 hypervisor flags verified (Q35 chipset, SMP 2 cores, 4096MB RAM, `virtio-serial-pci` IPC channel, dynamic VNC/WS display allocation, Dell/AMI SMBIOS string injection).
- [x] **WIN-02**: Sysmon XML event normalization (Event IDs 1, 3, 8/10, 11, 13, 22) and pe-sieve memory carving unit test suite (17/17 tests passing).
- [x] **WIN-03**: Parameterized Windows 10 live detonation dispatch (`--os windows_10 --sample samples/eicar.com`), COW overlay creation/unlinking, and SQLite `vault.db` session archival.
- [x] **WIN-04**: Frontend sample upload extension auto-mapping (`.exe`, `.dll`, `.sys`, `.bat`, `.ps1`, `.vbs`, `.msi`, `.com` -> `windows_10`) and dynamic microVM readiness status badge verified.

## Milestone v1.6 Requirements (Headless Server-Side PDF Dossier Generation - Validated)

### 11. Headless Server-Side PDF Dossier Generation & Export Integration
- [x] **PDF-01**: Clean-room PDF dossier engine `backend/app/reporting/pdf_generator.py` with executive verdict banner, process causality hierarchy, MITRE ATT&CK mapping, network IOCs, and verdict provenance breakdown. Headless Chromium execution with pure-python ReportLab fallback.
- [x] **PDF-02**: FastAPI endpoint `@router.api_route("/{session_id}/report.pdf", methods=["GET", "HEAD"])` returning `FileResponse` with `application/pdf`, attachment header, and on-disk caching at `sessions_dir/{session_id}/report.pdf`.
- [x] **PDF-03**: `ExportReportModal.tsx` directly downloads the compiled server PDF with `window.print()` fallback on offline failure.

## Milestone v1.7 Requirements (Master v1.0 Closure — Validated)

### 12. Hypervisor `usb-tablet`, QMP Lifecycle, Guest Shell & Native Detections (Phase 18)
- [x] **CTRL-01**: QEMU `-usb -device usb-tablet` cursor synchronization, reusable QMP helper `_send_qmp()`, VM lifecycle methods (`pause`, `resume`, `save_checkpoint`, `revert_checkpoint`, `reboot`), and FastAPI routes (`/pause`, `/resume`, `/checkpoint/save`, `/checkpoint/revert`, `/restart`).
- [x] **CTRL-02**: VirtIO guest shell execution across `guest/agent.py`, `guest/win_agent.py`, `VirtioReader`, `HypervisorSession.execute_guest_command()`, and `POST /api/v1/sessions/{id}/exec`.
- [x] **CTRL-03**: `VncDeck` `[ Screen (noVNC) ]` / `[ Terminal (Guest Shell) ]` tabs and interactive VM toolbar controls with clean disabled states on Standby and Vault Replay.
- [x] **DET-01**: Clean-room MIT YAML `SigmaEngine` + curated YAML rules in `backend/app/analysis/sigma_rules/` integrated into `verdict.py` `score_breakdown`.
- [x] **DET-02**: TLS ClientHello JA3 fingerprinting in `pcap_parser.py` and DoH/DoT/QUIC + JA3 IDS/blind-spot detection across `dns_sink.py`, `ids_engine.py`, and `blind_spots.py`.

## Milestone v1.8 Requirements (Phishing, Email, & Complex File Harnesses — Validated)

### 13. Phishing, Email, Archives, Shortcuts & Weaponized Documents (Phase 19)
- [x] **EML-01**: RFC 822 / MIME (.eml) and Outlook Compound (.msg via clean-room OLECompoundFile) email parsing, visual header extraction (From, To, Cc, Subject, Date, Message-ID, Return-Path, Reply-To), SPF/DKIM/DMARC status evaluation, chronological hop-relay graph generator with transit delays, safe defanged attachment extraction (`.malware`, `0o644`, SHA-256), and embedded URL extraction. Tags `T1566.001` and `T1566.002`.
- [x] **PHISH-01**: Advanced web threat analysis in `phishing.py`: multi-hop redirect tracing, credential harvest form detector, pure-Python 32-bit MurmurHash3 and MD5 favicon hashing, QR code finder pattern scanner, and client-side JavaScript HTML smuggling detector decoding Base64 payloads and defanging executables (`T1027.006`).
- [x] **ARCH-01**: Multi-format archive unpacker in `archive_extractor.py`: `.zip`, `.7z`, `.rar`, `.tar`, `.gz`, `.cab` with malware password dictionary brute-forcing (`infected`, `malware`, `1234`, `password`, `123456`), zip-bomb caps (250MB, 500 files, depth 5, traversal guard), file permission stripping (`0o644`), and container inspection for `.iso`/`.vhd`/`.img` tagging MOTW evasion (`T1553.005`).
- [x] **LNK-01**: Pure-Python MS-SHLLINK binary parser in `lnk_parser.py` extracting target path, command-line arguments, working dir, icon location, show commands (`SW_SHOWMINNOACTIVE`), ExtraData Tracker blocks (MachineID NetBIOS name, Droid GUIDs), whitespace padding tricks, and LOLBin execution triggers (`T1059.001`, `T1059.003`, `T1036.005`, `T1564.001`, `T1204.002`).
- [x] **DOC-01**: Weaponized document exploit triage in `document_triager.py`: Office OpenXML and OLE2 documents (macro detection, auto-exec hooks `AutoOpen`/`Document_Open`, Shell API triggers), RTF Equation Editor exploits (`CVE-2017-11882` / `\objdata`), PDF active actions (`/JavaScript`, `/Launch`, `/OpenAction`, `/EmbeddedFiles`), and active scripts (`.hta`, `.js`, `.vbs`, `.wsf`).
- [x] **API-01**: Preflight triage integration in `triage.py` & `static_pipeline.py`. Extracted child binaries automatically register into `session.secondary_payloads` for 1-click child detonation in the cockpit. Created dedicated REST endpoints at `/api/v1/analysis/{email, phishing/scan, archive/unpack, lnk, document}`.

## Traceability Matrix

| Requirement | Phase | Status |
|-------------|-------|--------|
| SHELL-01, SHELL-02 | Phase 12 | Validated |
| WEL-01, WEL-02, WEL-03 | Phase 12 | Validated |
| VAULT-01, VAULT-02, VAULT-03 | Phase 12 | Validated |
| COCKPIT-01..COCKPIT-06 | Phase 12 | Validated |
| CHEF-01, CHEF-02, CHEF-03 | Phase 12 | Validated |
| REP-01, REP-02, REP-03 | Phase 12 | Validated |
| PROD-01, PROD-02, PROD-03 | Phase 13 | Validated |
| ENG-01..ENG-04 | Phase 14 | Validated |
| EXP-01..EXP-03 | Phase 15 | Validated |
| WIN-01..WIN-04 | Phase 16 | Validated |
| PDF-01..PDF-03 | Phase 17 | Validated |
| CTRL-01..03, DET-01..02 | Phase 18 | Validated |
| EML-01, PHISH-01, ARCH-01, LNK-01, DOC-01, API-01 | Phase 19 | Validated |
| PDF-01..PDF-03 | Phase 17 | Validated |
| CTRL-01..CTRL-03 | Phase 18 | Validated |
| DET-01, DET-02 | Phase 18 | Validated |
