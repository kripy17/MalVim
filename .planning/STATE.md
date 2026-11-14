# Project State

**Current Milestone**: v2.1 Volatility 3 Memory Forensics & Auto Rule Synthesis (Phase 24 / Master Phase 17)  
**Current Phase**: Phase 24 (Volatility 3 memory analysis, T1-T2 segment diffs, auto-generation of Sigma/YARA/Suricata rules, benign corpus validation, Purple-Team mode)  
**Status**: Ready for Planning / Execution (Phase 23 Completed ✓)  
**Last Updated**: 2026-11-14  

## Summary
- **Milestone v2.0 (Mid-Run Forking, Differential Detonation Matrix, & Retro-Hunting — Phase 23)**:
  - **Mid-Run Forking (`FORK-01`)**: Implemented copy-on-write overlay chaining (`create_child_fork_overlay` via `qemu-img create -f qcow2 -b <parent> -F qcow2 <child>`) in `overlay.py` and `session_manager.py`. Enables instantaneous snapshot-based branching at execution timestamp $T$ with inherited process DAG, memory state, and telemetry. Wired `ForkSessionModal.tsx` in Cockpit with Time Fast-Forward (+1h, +1d, +30d), C2 Responder tasking, and Interactive branching strategies.
  - **Differential Detonation Matrix (`DIFF-01`)**: Built `backend/app/analysis/differential.py` computing comparative matrices between runs (Scoreboard Delta Banner, aligned process tree diff with unique_a/unique_b/shared status, network sink diffs with byte deltas, dropped artifact diffs). Automatically flags anti-analysis evasion tactics: Geofencing/Anti-CIS, Privilege Gating, Network Egress Activation, and Time Evasion.
  - **Threat Vault Retroactive Rule Hunting (`HUNT-01`)**: Created `backend/app/analysis/retro_hunter.py` with multi-threaded parallel rule evaluation across historical Threat Vault sessions (<2.0s latency) for both Sigma (YAML) and YARA rules. Provides exact forensic snippet citations (PID, process name, command-line, file offset).
  - **Deterministic Record/Replay Harness (`RR-01`)**: Implemented `backend/app/hypervisor/qemu_replay.py` with `QemuRecordReplayConfig` generating `-icount shift=auto,rr=record|replay,rrfile=...` and strictly enforcing TCG software emulation mode.
  - **Frontend Views & Navigation (`UI-01`)**: Implemented `/differential` (`DifferentialView.tsx`) and `/tools/retro-hunt` (`RetroHuntView.tsx`) with dark AnyRun blueprint design, zero horizontal overflow at `1440×900`, keyboard navigation, and `NavigationRail.tsx` integration.
  - **Verification**:
    - Backend test suite: `pytest backend/tests/` -> **240/240 passing tests (100%) in 14.48s**.
    - Frontend build: `tsc -b && vite build` -> **0 errors** in 2.61s (`dist/assets/index-BlO0oF4p.js 955.70 kB`).
    - Playwright Chromium visual audit: `node scripts/verify_phase23_ui.cjs` -> **0 errors, 0 overflow at 1440×900**.  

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
- **Milestone v1.7 (Master v1.0 Closure — Phase 18)**:
  - **Roadmap Sync**: Synchronized `docs/MASTER_ROADMAP.md` and reconciled Phases 1–27 across `.planning/{ROADMAP,PROJECT,REQUIREMENTS,STATE}.md`.
  - **Hypervisor Control & VirtIO Guest Shell (`CTRL-01..03`)**: Added `-usb -device usb-tablet`, `_send_qmp()`, `/pause`, `/resume`, `/checkpoint/save`, `/checkpoint/revert`, `/restart`, bidirectional `/exec` across `VirtioReader` + `guest/agent.py` + `guest/win_agent.py`, and `VncDeck` Screen/Terminal tabs + toolbar controls synced with `AnalystCockpit.tsx`.
  - **Detection Engine Expansions (`DET-01..02`)**: Implemented clean-room MIT YAML `SigmaEngine` + 6 starter rules integrated into `verdict.py` `score_breakdown`, GREASE-filtered TLS ClientHello JA3 extraction in `pcap_parser.py`, and DoH/DoT/QUIC + JA3 IDS/blind-spot rules across `dns_sink.py`, `ids_engine.py`, and `blind_spots.py`.
- **Milestone v1.8 (Phishing, Email, & Complex File Harnesses — Phase 19)**:
  - Complete email forensics, quishing/HTML smuggling, password-protected archive brute force, LNK parser, and document exploit triage (`206/206` pytest pass).
- **Milestone v1.9 (Protocol Simulation & Interactive C2 Emulation — Phase 20)**:
  - **Protocol Sinks (`C2-01`)**: Pure-Python rootless async daemons in `backend/app/network/fake_services.py` for SMTP (ports 25, 587; ESMTP AUTH PLAIN/LOGIN, message body parsing, attachment defanging to `0o644 .malware`), IRC (port 6667; RFC 2812 numerics, `NICK`, `USER`, `JOIN`, `PRIVMSG` extraction), FTP (port 21; `USER`/`PASS` credential capture, `PASV` data channel, `STOR` upload defanging), and SMB/raw TCP (port 445; SMB2 negotiate header synthesis, NTLMSSP authentication capture). Integrated into `session_manager.py` with QEMU `guestfwd` rules on `192.168.100.2`.
  - **DNS Tunneling Engine (`C2-02`)**: Built `backend/app/network/dns_tunneling.py` computing Shannon entropy for query labels, enforcing length thresholds (>24 chars), decoding Base32/Base64/Hex chunks, and delivering simulated downstream tasking in TXT responses (`T1071.004`, `T1048.003`). Hooked into `backend/app/network/dns_sink.py`.
  - **C2 Fingerprint Engine (`C2-03`)**: Implemented `backend/app/network/c2_fingerprint.py` with signatures for Cobalt Strike (8-bit URI checksum 92/93, Malleable paths/cookies), Havoc C2 (`0x44454d4f4e` magic marker), Metasploit Meterpreter (reverse HTTP checksum 92), Sliver (procedural asset masquerade), and Mythic (UUID framing). Wired into `http_sink.py` and `verdict.py`.
  - **Scriptable C2 Responder (`C2-04`)**: Created `backend/app/network/c2_responder.py` rule engine with templates (`Cobalt Strike Stager`, `Kill / Sleep Task`, `Generic Shellcode Inject`, `Mock 200 OK`) and REST endpoints in `sessions.py` (`GET`/`POST`/`DELETE /api/v1/sessions/{id}/c2/rules`, `GET /c2/activity`, `GET /c2/sinks`, `GET /c2/templates`).
  - **Tor Onion Gateway (`C2-05`)**: Developed `backend/app/network/tor_gateway.py` pure-Python SOCKS5 listener (RFC 1928) intercepting `.onion` darknet destinations and emitting `T1090.003` forensic telemetry without physical network egress.
  - **Frontend Cockpit Integration (`C2-06`)**: Added `[ C2 Sinks ]` tab in `CausalityDeck.tsx`, built `C2SinksView.tsx` with listener status cards, captured credentials table, stolen files table, C2 fingerprint badges, and interactive rule manager; updated `ReportView.tsx` with C2 emulation section. Keyboard shortcut `7` mapped in `AnalystCockpit.tsx`.
  - **Verification**:
    - Frontend build: `tsc -b && vite build` -> **0 errors** (3.14s).
    - Backend test suite: `pytest backend/tests/ -v` -> **215/215 passing tests (100%) in 14.75s**.
    - Playwright Chromium visual audit: `node scripts/verify_phase20_ui.cjs` -> **0 errors, 0 overflow at 1440x900**.
- **Milestone v1.10 (DuckDB Columnar Telemetry, OCSF/ECS & Signed Case Bundles — Phase 21)**:
  - **DuckDB Columnar Engine (`DK-01`)**: Implemented `backend/app/telemetry/duckdb_engine.py` converting guest events and network sinks into Snappy-compressed Parquet (`events.parquet`, `network.parquet`), in-memory sandboxed query executor with read-only statement validation (strictly blocking DDL/DML, timeouts enforced via `max_execution_time`), and 6 pre-built threat hunting query presets.
  - **Telemetry Schema Normalizers (`DK-02`)**: Built dual normalizers `ocsf_normalizer.py` (OCSF v1.1.0 mapping classes 1007, 1001, 4001, 4002, 4003, 2001) and `ecs_normalizer.py` (ECS v8.x mapping process, file, network, dns, http, threat) supporting JSON and NDJSON streaming endpoints.
  - **Signed Case Bundles (`DK-03`)**: Built `backend/app/reporting/case_bundle.py` packaging portable `.openware` gzipped tar archives with SHA-256 manifest and HMAC signature. Supports export, integrity checking, and Threat Vault auto-indexing with 100% round-trip fidelity.
  - **Threat Intel Exporters (`DK-04`)**: Created OASIS STIX 2.1 JSON bundle (`stix_exporter.py`), MISP 2.4 JSON Event (`misp_exporter.py`), and Mandiant OpenIOC 1.1 XML (`openioc_exporter.py`).
  - **SIEM & SOAR Forwarders (`DK-05`)**: Implemented `soar_forwarders.py` dispatcher for Elasticsearch/OpenSearch bulk ingestion, Splunk HEC, Wazuh, TheHive/Cortex, and signed HTTPS webhooks with complete dry-run validation.
  - **Analyst Notes Track (`DK-06`)**: Developed `annotations.py` supporting notes CRUD in `notes.json` with ReportLab PDF and HTML dossier Section 5 integration.
  - **Frontend Cockpit & Vault Parity (`DK-07`)**: Added `[ SQL Hunt ]` tab to `CausalityDeck.tsx` (hotkey `8`), created `SqlHuntView.tsx` with presets, monospace SQL editor, CSV export, execution badge, and schema drawer; updated `ExportReportModal.tsx` with `.openware`, OCSF, ECS, MISP, OpenIOC, and SOAR forwarding panel; updated `VaultView.tsx` with `📦 Import Case (.openware)` button.
  - **Verification**:
    - Frontend build: `tsc -b && vite build` -> **0 errors** (3.04s).
    - Backend test suite: `pytest backend/tests/ -v` -> **226/226 passing tests (100%) in 13.02s**.
    - Playwright Chromium visual audit: `verify_phase21_ui.cjs` -> **0 errors, 0 overflow at 1440x900**.
