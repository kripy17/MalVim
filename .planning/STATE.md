# Project State

**Current Milestone**: v1.0.0 Production Release (Milestone v3.0 Complete)  
**Current Phase**: Slice 6 (Production Packaging, Multi-Stage Docker, E2E Regression Harness, Multi-Page Playwright Audit & v1.0.0 Tagging)  
**Status**: Completed ✓ (Master Roadmap Phases 1–28 + Slices 1, 2, 3, 4, 5 & 6 — 100% Complete)  
**Last Updated**: 2026-11-23  

## Summary
- **Slice 6 (Production Distribution, Automated E2E Regression & v1.0.0 Final Release)**:
  - **Track 1: Production Packaging & Containerization**:
    - Multi-stage `Dockerfile`: Stage 1 (`frontend-builder`, Node 22-alpine) compiling React 19 + Vite frontend to `frontend/dist`; Stage 2 (`runtime`, Python 3.12-slim) with KVM/QEMU multi-arch emulation packages (`qemu-system-x86`, `qemu-system-arm`, `qemu-system-mips`, `libpcap-dev`, `tcpdump`, `curl`, `tesseract-ocr`), non-root `openware` service account with `kvm` access, and health check.
    - Production `docker-compose.yml`: Hardware virtualization device passthrough (`/dev/kvm`), `NET_ADMIN` and `SYS_PTRACE` capabilities, volume mounts for `openware_vault` and `./guest/images`, binding to port 8000.
    - Production systemd unit file (`scripts/openware.service`): Headless SOC appliance service with automatic restart, KVM device permissions, and resource limits.
    - Standalone Production Gateway (`scripts/dev.sh --prod`): Single-port air-gapped server on `:8000` serving both REST/WebSocket APIs and compiled SPA from `frontend/dist` with zero Node runtime dependencies.
  - **Track 2: Master Automated E2E Regression Harness (`scripts/execute_e2e_regression.py`)**:
    - Python test runner validating all 10 core forensic subsystems sequentially with 100% pass rate:
      1. System & Doctor Diagnostics (`/health`, `/api/v1/system/doctor`)
      2. Live Hypervisor Detonation & Telemetry Streaming (`/sessions/detonate`, `/timeline`, `/verdict`)
      3. Threat Vault Persistence & Session Rehydration (`/vault/{id}`, `/vault/stats`)
      4. Differential Detonation Matrix & Evasion Heuristics (`/analysis/differential`)
      5. Multi-Standard Forensic Exports (HTML, PDF, STIX 2.1, PCAP, signed `.openware`)
      6. Threat Vault Retroactive Hunting (Sigma YAML & YARA rules)
      7. Volatility 3 Memory Forensics & malfind RWX inspection (`/memory/dump`, `/memory/scan`)
      8. Scaled Cluster Multi-Lane Task Queue (`/cluster/tasks`, `/cluster/status`)
      9. Standalone Python Client SDK (`OpenWareClient` cluster status, task listing, vault search)
      10. Model Context Protocol (MCP) Server Tool Execution (`openware_get_cluster_status`)
  - **Track 3: Multi-Page Production Playwright Visual Audit (`scripts/verify_slice6_release_e2e.cjs`)**:
    - Sequentially navigated all 8 core views at 1440×900:
      1. `/` (Welcome & Detonation Launchpad)
      2. `/sandbox` (Analyst Cockpit) -> `slice6_prod_cockpit.png`
      3. `/vault` (Threat Vault) -> `slice6_prod_vault.png`
      4. `/differential` (Differential Detonation Matrix)
      5. `/report` (Forensic Dossier) -> `slice6_prod_dossier.png`
      6. `/tools/cluster` (Scaled Cluster Dashboard) -> `slice6_prod_cluster.png`
      7. `/tools/retro-hunt` (Threat Vault Retro-Hunter)
      8. `/tools/cyberchef` (CyberChef Deobfuscation Studio)
    - Verified 0 console errors, 0 page errors, and 0 horizontal scroll overflow (`scrollWidth <= clientWidth`) across all 8 pages.
  - **Track 4: Production Release Documentation & Tagging (`RELEASE.md`)**:
    - Authored comprehensive `RELEASE.md` covering virtualization architecture, bare-metal deployment, Docker Compose, systemd daemon, Python SDK quickstart, MCP server configuration, and REST API reference.
    - Tagged `v1.0.0` production release on `main`.
- **Slice 5 (Scaled Cluster, Queue Scheduling, Threat Harvester & MCP Integration)**:
  - **Track 1: Distributed Multi-Lane Detonation Task Queue & Active Tasks Management**:
    - Frontend `ClusterDashboardView.tsx` bound to live backend state:
      - `GET /api/v1/cluster/tasks?limit=25` for active and enqueued task table rendering task ID, target hash, OS profile, priority lane, and status badges.
      - Manual task enqueue dialog modal (`#btn-enqueue-task`, `#btn-submit-task`, `#task-input-hash`, `#task-input-filename`, `#task-select-profile`, `#task-select-priority`, `#task-input-timeout`) submitting `POST /api/v1/cluster/tasks`.
      - Real-time task cancellation action button (`DELETE /api/v1/cluster/tasks/{task_id}`) with optimistic UI updating.
    - Multi-lane priority dispatching (HIGH -> NORMAL -> BATCH) with FIFO ordering per lane and non-blocking asynchronous worker pools.
  - **Track 2: Pre-Warmed MicroVM Standby Pools**:
    - Live telemetry for 5 guest profiles (`linux_alpine`, `linux_ubuntu`, `windows_10`, `linux_mips`, `linux_arm64`).
    - Hot-standby slot gauges, sub-500ms time-to-detonation (averaging 320ms badge), active detonation counts, and automatic recycling back to warm standby.
  - **Track 3: Autonomous Threat Harvester & Enterprise RBAC Key Governance**:
    - Real-time crawler toggle (`POST /api/v1/cluster/harvester/toggle`) and on-demand OSINT crawl trigger (`POST /api/v1/cluster/harvester/poll` via `#btn-trigger-crawl`).
    - Deduplication against indexed Threat Vault records and active harvester caches.
    - Scoped API key generator modal (`#btn-generate-key`) issuing `ow_live_...` raw tokens with copyable clipboard reveal (`#raw-token-display`, `#btn-copy-token`), key revocation, and immutable security audit log streaming (`/api/v1/cluster/audit`).
  - **Track 4: Standalone Python Client SDK (`openware_sdk`)**:
    - Synchronous `OpenWareClient` and asynchronous `AsyncOpenWareClient` supporting:
      - `get_cluster_status`, `submit_task`, `list_tasks`, `get_task`, `cancel_task`.
      - `detonate`, `get_session`, `get_report`, `query_sql`, and `search_vault`.
      - Dependency injection / custom client support for high-fidelity testing and air-gapped automation.
  - **Track 5: Air-Gapped Model Context Protocol (MCP) Server**:
    - Stdio JSON-RPC MCP server (`backend/app/mcp/server.py`) exposing 7 specialized forensic and orchestration tools:
      - `openware_search_vault`, `openware_get_session_telemetry`, `openware_get_process_tree`, `openware_query_sql`, `openware_get_report`, `openware_get_cluster_status`, `openware_detonate_sample`.
    - Registered CLI subcommand `malvim mcp` launching the server over stdio for agentic AI workflows.
  - **Track 6: Verification**:
    - Full backend test suite: `314/314` passing tests (100% pass rate) in 27.62s, including 7 new tests in `backend/tests/test_slice5_cluster_sdk_and_mcp.py`.
    - Clean frontend production build: `tsc -b && vite build` clean in 3.42s with all chunk bundles strictly under 600 kB (`ClusterDashboardView` chunk 30.95 kB).
    - Playwright visual audit (`scripts/verify_slice5_cluster_ui.cjs`) verified at 1440×900 with 0 console errors, 0 page errors, and 0 horizontal overflow. Visual artifact saved to `slice5_cluster_ui.png`.
- **Slice 4 (Forensic Dossier, Exports, SOAR Forwarding & Dev Proxy Hardening)**:
  - **Track 0: Developer Proxy Hardening & Backoff**:
    - `frontend/vite.config.ts`: Configured Vite custom logger suppressing `ECONNREFUSED` spam and throttling amber warning `[OpenWare Dev Proxy] Backend gateway offline at 127.0.0.1:8000. Start backend via ./scripts/dev.sh` to once every 10s.
    - Uniform HTTP 503 JSON proxy error handler across `/api`, `/health`, and `/ws`.
    - `frontend/src/hooks/useBackendHealth.ts`: Adaptive polling backoff (5s when healthy, 15s when disconnected).
    - `scripts/dev.sh`: Hardened launcher ensuring unified `PYTHONPATH` resolution.
  - **Track 1: Air-Gapped Forensic Dossier View (`ReportView.tsx`)**:
    - 8 analytical sections: Executive Verdict Banner & score gauge, MITRE ATT&CK Matrix, Key Process Execution Hierarchy, Network & DNS Dossier, Volatility 3 Memory Findings (malfind RWX, DKOM hidden procs, netscan sockets), Dropped File Artifacts & Persistence mechanisms, Adversary C2 / IoT Botnet Intelligence, and Analyst Field Notes CRUD.
    - Print-optimized CSS rules in `anyrun_blueprint.css` hiding toolbars, rails, and action buttons during `window.print()`.
    - Direct download action toolbar wired to JSON, PCAP (`/pcap`), STIX 2.1 (`/export/stix`), `ExportReportModal`, `RuleSynthesisModal`, and Sample ZIP.
  - **Track 2: Interactive Analyst Field Notes CRUD Lifecycle**:
    - Full CRUD operations: interactive note card list, "➕ Add Field Note" button, accessible dialog modal (`#note-input-title`, `#note-select-severity`, `#note-input-anchor`, `#note-input-author`, `#note-input-tags`, `#note-input-content`, `#btn-save-field-note`), inline edit, and delete.
    - Optimistic client updates backed by backend persistence via `GET`, `POST`, `PUT`, `DELETE /api/v1/sessions/{id}/notes` using `AnalystNote` model and disk storage (`notes.json`).
    - Dynamic injection of field notes into generated HTML reports and executive PDF dossiers (Section 5: Analyst Field Notes & Forensic Annotations).
  - **Track 3: Multi-Standard Export Pipeline & SIEM/SOAR Dispatcher**:
    - Multi-standard export modal (`ExportReportModal.tsx`) with 8 export options: Signed Case Bundle (`.openware`), PDF Dossier, HTML Dossier, Raw PCAP (`/pcap`), OASIS STIX 2.1, MISP 2.4, OpenIOC 1.1, OCSF (JSON/NDJSON), and Elastic Common Schema (ECS JSON/NDJSON).
    - Outbound SIEM & SOAR Dispatch tab supporting destinations: `elasticsearch`, `opensearch`, `splunk`, `wazuh`, `thehive`, and `webhook` with HMAC-SHA256 signature.
    - Interactive "🧪 Test Connection (Dry Run)" validating dispatch payloads and rendering syntax-highlighted preview blocks (`#soar-preview-block`).
  - **Track 4: Verification**:
    - Full backend test suite: `307/307` passing tests (100% pass rate) in 16.20s (`backend/tests/test_slice4_dossier_and_exports.py`).
    - Clean frontend production build: `tsc -b && vite build` clean in 4.16s with all chunk bundles strictly under 400 kB (`ReportView` chunk 43.75 kB).
    - Playwright visual audit (`scripts/verify_slice4_dossier_ui.cjs`) verified at 1440×900 with 0 console errors, 0 page errors, and 0 horizontal overflow. Visual artifact saved to `slice4_dossier_ui.png`.
  - **Differential Detonation Matrix (`/differential`)**:
    - Query parameter resolution: accepts both `session_a`/`session_b` and `a`/`b` query parameters with automatic population and live execution on mount.
    - Selectors populated with real completed sessions from `/api/v1/vault?limit=50` showing sample names, OS profile badges, and threat scores, alongside direct manual input.
    - Tabbed comparative analysis:
      - `Process Execution DAG Diff`: unique A in emerald/cyan, unique B in amber, shared in cyan/slate with command-line diffs.
      - `Network Sinks Diff`: comparative DNS queries, HTTP URLs, and remote IPs unique to A vs B.
      - `Dropped Files & Persistence`: comparative file drops, hashes, and size deltas.
      - Dynamic Evasion Heuristics Banner highlighting Geofencing, Anti-CIS, Privilege Gating, and Network Gating.
  - **Threat Vault Retroactive Hunter (`/tools/retro-hunt`)**:
    - Multi-engine detection syntax supporting both Sigma (YAML) and YARA rules.
    - Added production templates: `Suspicious PowerShell Download & Execute` (Sigma), `Volume Shadow Copy Deletion via VSSAdmin` (Sigma), `Mimikatz Sekurlsa In-Memory Carving` (YARA), and `Cobalt Strike Beacon Stager Header` (YARA).
    - Sub-2.0s historical search across vault entries via `POST /api/v1/vault/retro_hunt` with offline scanning across in-memory telemetry bundles.
    - Expandable matched session cards with event match snippets and `⚡ Rehydrate in Cockpit` routing (`/sandbox?session={id}`).
    - Slide-Over Past Hunts History Drawer (`GET /api/v1/vault/retro_hunt/history`) with 1-click `Load into Editor ➔` action and `Escape` dismissal.
  - **Volatility 3 Memory Forensics (Cockpit `[ Memory ]` Tab)**:
    - Live physical RAM dump capture via `POST /api/v1/sessions/{id}/memory/dump` with catalog listing (`GET /api/v1/sessions/{id}/memory/dumps`).
    - Volatility 3 pure-Python introspection scanning (`POST /api/v1/sessions/{id}/memory/scan`) detecting DKOM unlinked processes (`pslist` vs `psscan`), unbacked executable memory (`malfind` RWX regions with entropy and disassembly), sockets (`netscan`), and SSDT syscall hooks (`ssdt`).
    - Slide-Over Deep Hex & Disassembly Inspector Drawer for `malfind` regions:
      - 16 Bytes/line Hex Dump with ASCII gutter and relative offsets.
      - Pure-Python x86/x64 instruction disassembly list with mnemonic alignment.
      - Carved strings preview, "Copy Hex", "Copy Disassembly", and "🍳 Send to CyberChef" deep link action.
    - Temporal Memory Diffing ($T_1 \leftrightarrow T_2$) via `POST /api/v1/sessions/{id}/memory/diff` flagging `UNPACKING_DETECTED` on Shannon entropy surges.
  - **CyberChef Deobfuscation Studio (`/tools/cyberchef`)**:
    - Embedded 4-column layout: Operations Palette (Favorites, Data Format, Extraction) | Recipe Pipeline | Input Data (with char/byte counter & sample payloads) | Output Result.
    - Real-time client-side transforms with Auto-Bake and manual Bake Recipe actions.
    - Deep-linked payload forwarding from `activeCyberChefInput` in `TelemetryContext`, with 1-click `🍳 Chef` triggers across Cockpit Telemetry deck, Network Sinks view, IOC view, and Memory malfind inspector.
    - 1-click "Save IOCs to Vault" and "Use as Input" forwarding.
  - **Verification**:
    - Full backend test suite: `301/301` passing tests (100%) in 18.41s (`backend/tests/test_slice3_specialized_workbenches.py`).
    - Clean frontend production build: `tsc -b && vite build` clean in 3.42s with all chunk bundles strictly under 400 kB.
    - Playwright visual audit (`scripts/verify_slice3_workbenches_ui.cjs`) verified at 1440×900 with 0 console errors, 0 page errors, and 0 horizontal overflow. Visual artifacts generated:
      - `slice3_differential_ui.png`
      - `slice3_retrohunt_ui.png`
      - `slice3_cyberchef_ui.png`
      - `slice3_memory_forensics_ui.png`

- **Slice 2 (Cold Replay, Threat Vault & Case Portability)**:
  - **Zero-Mock Vault Management & Batch Deletion**:
    - Replaced mock toasts with production endpoints: `DELETE /api/v1/vault/{session_id}` (atomic DB record deletion and on-disk directory purge), `POST /api/v1/vault/batch/delete` (bulk session ID deletion), and `POST /api/v1/vault/prune` (configurable pruning with `clean_only`, `orphans_only`, and `older_than_days` cutoff).
    - Multi-select session management with master header checkbox, per-row checkboxes with `e.stopPropagation()`, and persistent selection state.
    - Sticky Cyber Obsidian Batch Action Bar: selection counter, `Clear Selection`, bulk `.openware` export, bulk deletion confirmation modal with session preview, and differential matrix routing.
    - Interactive Prune Modal (`Threat Vault Maintenance`) with granular cleanup toggles and keyboard `Escape` dismissal.
  - **Cryptographically Signed Case Bundles (`.openware`)**:
    - Per-row 1-click export via `GET /api/v1/sessions/{id}/export/bundle` generating compressed tarballs containing manifest, session metadata, event streams, network PCAP/sinks, process trees, and HMAC-SHA256 signature (`manifest.sig`).
    - Secure verification and import round-trip (`POST /api/v1/vault/import/bundle`) validating HMAC-SHA256 signatures and SHA-256 file digests, returning strict `HTTP 400 Bad Request` upon payload tampering.
  - **Defanged Sample Carving**:
    - 1-click download of original sample binaries via `GET /api/v1/sessions/{id}/sample` defanged with `0644` permissions, `.malware` extension, and `Content-Disposition: attachment`. Added fallback resolution to active sessions, vault DB records, and the local `samples/` repository.
  - **Cross-Workflow Routing**:
    - Multi-select integration: Selecting exactly 2 sessions enables `⚖️ Compare in Differential` on the sticky action bar, routing directly to `/differential?session_a={id1}&session_b={id2}` for side-by-side behavioral comparison.
  - **Cold Replay Telemetry Reconstruction**:
    - 1-click rehydration from SQLite into the Analyst Cockpit (`/sandbox?session={id}`) without data loss, reconstructing process DAGs, timeline telemetry, network sinks, scrubber heatmaps, VNC watermark overlays, and threat provenance scores.
  - **Verification**:
    - Full backend test suite pass (`297/297` tests passing in 22.02s), including 6 new tests in `backend/tests/test_slice2_vault_and_bundles.py`.
    - Clean frontend production build (`tsc -b && vite build` clean in 3.51s, `VaultView` chunk 36.10 kB, main bundle 288.51 kB, well under 600 kB limit).
    - Playwright visual audit (`scripts/verify_slice2_vault_ui.cjs`) verified at 1440×900 with 0 console errors, 0 page errors, 0 horizontal overflow, column sorting, search filtering, sticky action bar, prune modal, and cold replay rehydration into Cockpit. Visual artifacts saved to `slice2_vault_ui.png` and `slice2_vault_selected.png`.

- **Slice 1 (Live Detonation Loop & Interactive Dual-Deck Cockpit)**:
  - **Unified Hypervisor Control API (`POST /api/v1/sessions/{id}/control`)**:
    - Implemented `SessionControlRequest` model supporting standard actions: `exec` (VirtIO guest commands), `pause` (QMP `stop`), `resume` (QMP `cont`), `reboot`/`restart` (QMP `system_reset`), `checkpoint/save`/`snapshot` (QMP `savevm`), `checkpoint/revert`/`loadvm` (QMP `loadvm`), `fast_forward`, `panic`, and `terminate`.
    - Added test suite `backend/tests/test_slice1_cockpit_control.py` (5 tests passing in 0.64s).
  - **Left Deck Viewport & Hardware Controls**:
    - Viewport switcher: Toggle between `Screen (noVNC)` RFB display and `Terminal (Guest Shell)` with real-time VirtIO shell execution.
    - VNC aspect ratio toggle: Switch between `📐 Fit` and `🔍 1:1` native pixel scaling.
    - VM controls toolbar: Integrated Fast-Forward button (+60s via `/control`) and Panic Kill button (`panic` via `/control`).
  - **Transport & Playback Scrubber**:
    - Dragging & seeking with 0.1s resolution (`Math.round(pct * duration * 10) / 10`) backed by window mouse listeners tracking cursor outside scrubber track.
    - Multitrack event density heatmap with color-coded deduplicated markers: Blue (Process), Cyan (Network), Amber (File/Registry), and Purple (Keyframe screenshot).
  - **Lower Telemetry Deck Polish**:
    - Added 1-click "Send to CyberChef" (`🍳 Chef`) triggers across HTTP Requests, TCP/UDP Connections, and DNS Queries tables.
    - Added SHA-256 hash column in Files table with 1-click clipboard copy.
  - **Right Deck Causality Tabs & Cross-Filtering**:
    - Completed all 12 Causality tabs in the header tab rail: `Processes`, `Events`, `Network`, `Registry`, `IOCs`, `ATT&CK`, `C2 Sinks`, `SQL Hunt`, `Memory`, `IoT / Botnet`, `Graph`, and `Trace`.
    - SQL Hunt PID cross-filtering: Auto-injects `selectedPid` into DuckDB queries and surfaces high-contrast `[ 🔍 PID: {selectedPid} ]` filter tag in the controls bar.
    - Threat score banner: Interactive toggle opening `ScoreProvenancePopover` on click with hover feedback.
  - **Zero-Crash Modal Ergonomics**:
    - Standardized `Escape` keydown listeners, `aria-modal="true"`, and backdrop click dismissal across all dialogs (`RuleSynthesisModal`, `SampleUploadModal`, `DetonationFinishModal`, `HotkeyHelpModal`, `BackendDiagnosticsModal`).
  - **Verification**:
    - Backend test suite: `PYTHONPATH=backend /home/kripy/.venv_py312/bin/pytest backend/tests/ -q` -> **291/291 passing tests (100%) in 18.08s**.
    - Clean frontend build: `tsc -b && vite build` -> **0 errors** in 3.24s (`dist/assets/index-Dz5qBdLl.js 288.51 kB`).
    - Live detonation test: Verified on `linux_alpine` (`crypto_miner_sim.sh`): COW overlay created in 735.06ms, QEMU PID 188443, 17 events streamed, DNS sink intercepted, verdict `MALICIOUS`, score 100, clean unlinking and SQLite vault archival.
    - Playwright visual audit: Verified at 1440×900 with 0 console errors, 0 page errors, 0 overflow across standby cockpit, live session replay, and all modals (`scripts/verify_slice1_cockpit_ui.cjs`). Visual artifacts saved to `slice1_cockpit_ui.png` and `slice1_cockpit_with_session.png`.

## Summary
- **Milestone v2.5 (Production Hardening, Visual Polish & Zero-Crash Architecture — Phase 28)**:
  - **Operational Resilience & Absolute Paths**:
    - Resolved base guest image paths (`OS_BASE_IMAGES`), direct kernel boot artifacts (`vmlinuz-virt`, `initramfs-virt`), and cloud-init generators using `settings.GUEST_IMAGE_DIR` and `settings.PROJECT_ROOT` across `session_manager.py` and `api/system.py`, completely eliminating HTTP 400 image not found errors regardless of working directory.
    - Added route aliases `/{session_id}/network/sinks` and `/{session_id}/network_sinks` in `backend/app/api/sessions.py` to prevent 404 errors during network polling, and added `/api/health` alias in `main.py`.
    - Added Vite proxy `error` event handler in `frontend/vite.config.ts`, writing structured HTTP 503 JSON responses on `ECONNREFUSED` instead of dumping raw Node socket dumps.
  - **Backend Health Monitoring**:
    - Created `useBackendHealth.ts` hook polling `/api/health` and `/health` every 5s with auto-recovery.
    - Added dynamic health indicator in `NavigationRail.tsx` supporting collapsed (56px) and expanded modes (emerald "BACKEND ONLINE :8000" / pulsing rose "BACKEND OFFLINE").
    - Created `BackendDiagnosticsModal.tsx` displaying gateway status, 1-click copyable `./scripts/dev.sh`, and live connection retry.
    - Integrated offline warning banner and submit disabling in `SampleUploadModal.tsx`.
  - **Zero-Crash Error Boundaries & Code Splitting**:
    - Created `AppErrorBoundary.tsx` wrapping the application root with reload and storage-reset recovery actions.
    - Created `PanelErrorBoundary.tsx` wrapping deck panels (`VncDeck`, `PlaybackScrubber`, `CockpitTelemetryDeck`, `CausalityDeck`) and every causality tab (`dag`, `events`, `network`, `registry`, `iocs`, `attack`, `c2`, `sql`, `memory`, `botnet`, `graph`, `trace`).
    - Configured route-level `React.lazy()` with `Suspense` and `ViewLoadingFallback`.
    - Configured Vite `manualChunks` (`vendor-react`, `vendor-novnc`, `vendor-icons`), reducing main bundle size to 287 kB (<600 kB constraint).
  - **Cyber Obsidian Visual Polish & Ergonomics**:
    - Standardized Cyber Obsidian color tokens, prioritized `@fontsource/ibm-plex-sans` and `@fontsource/jetbrains-mono`, custom thin scrollbars, and `.tabular-nums` in `anyrun_blueprint.css`.
    - Integrated stacked toasts via `ToastContainer.tsx` and `showToast` across `VaultView.tsx`, `ExportReportModal.tsx`, and Cockpit.
    - VNC Deck: aspect ratio toggle (`📐 Fit` vs `🔍 1:1`) and "Archived Session Replay" watermark overlay when replaying or demo.
    - Process Tree DAG: added zoom controls (`-`, `+`, percentage badge) and `Fit` button with `tabular-nums`.
    - Virtualized Trace Table: hover copy buttons for target/arguments and `tabular-nums` formatting for time/PID.
    - DuckDB sandbox: enforced `SET max_memory = '512MB'` and `SET max_execution_time`.
  - **Verification**:
    - Backend test suite: `pytest backend/tests/` -> **286/286 passing tests (100%) in 18.17s** (including 5 new tests in `test_phase28_zero_crash_and_health.py`).
    - Clean frontend build: `tsc -b && vite build` -> **0 errors** in 3.46s (`dist/assets/index-CAgmI6aC.js 287.05 kB`).
    - Live detonation test: Verified on `linux_alpine` (`crypto_miner_sim.sh`) with 17 streamed events, DNS sink interception, score 100 MALICIOUS, clean unlinking, and SQLite vault archival.
    - Playwright Chromium visual audit: `node scripts/verify_phase28_polish_ui.cjs` -> **0 errors, 0 overflow at 1440×900**, with visual artifact saved to `phase28_polish_ui.png`.

## Summary
- **Milestone v2.4 (Cross-Cutting Engineering Tracks A–C — Phase 27)**:
  - **Track A (High-Velocity UI, WebGL Behavioral Graph & Command Palette)**:
    - Built `frontend/src/deck/right/BehaviorGraphView.tsx`: 2D Canvas force-directed graph renderer capable of simulating and rendering 5,000+ nodes and edges at 60 FPS. Supports interactive physics simulation (Coulomb repulsion, Hooke spring attraction, velocity damping), drag-to-pan, wheel zoom, node clustering by tactic/process, hover inspection tooltips, and click-to-focus PID causality filter. Integrated as `[ Graph ]` tab (hotkey `0`) in `CausalityDeck.tsx`.
    - Built `frontend/src/deck/right/VirtualizedTraceTable.tsx`: Zero-lag windowed table rendering for 100k+ rows with sub-16ms frame budget. Features monospace layout, event category pill filters, regex/fuzzy search, PID isolation, 100,000-row stress mode toggle, and slide-in JSON payload inspector drawer. Integrated as `[ Trace ]` tab in `CausalityDeck.tsx`.
    - Built `frontend/src/components/palette/CommandPalette.tsx`: Global modal activated via `Ctrl+K` / `Cmd+K` (or ⌘K badge in `TopBar.tsx`), with instant fuzzy filtering across navigation routes (`Cockpit`, `Vault`, `Differential`, `Retro-Hunt`, `Purple Team`, `Cluster`, `Dossier`, `CyberChef`), active session PIDs, and forensic actions.
  - **Track B (Hardened Guest Image Factory & Self-Diagnostic CLI)**:
    - Authored `guest/build_ubuntu.sh` and `guest/build_windows.sh`: Automated unattended installation scripts provisioning VirtIO drivers, Sysmon XML configurations, auditd rules, and anti-analysis cloaking (syntax verified with `bash -n`).
    - Implemented `backend/app/cli/doctor.py`: Diagnostics engine running 7 system checks (KVM acceleration, QEMU emulators, base disk images, session directory permissions, SQLite WAL `vault.db`, pure-Python packages, and network port availability). Integrated into CLI runner (`openware doctor` / `python -m app.cli doctor`) and REST API `GET /api/v1/system/doctor`.
    - Implemented `backend/app/analysis/benign_benchmark.py`: Benchmarking suite evaluating 53 enterprise processes against detection rules and asserting `< 2.0%` false positive rate.
  - **Track C (Autonomous SOC Forensic Dossiers & Production Hardening)**:
    - Authored 3 long-form reference SOC incident dossiers: `docs/forensics/DOSSIER_EMOTET_MALWARE.md` (Banking Trojan), `docs/forensics/DOSSIER_MIRAI_IOT_BOTNET.md` (IoT Botnet), and `docs/forensics/DOSSIER_REDLINE_INFOSTEALER.md` (PE32 .NET InfoStealer).
    - Fixed OCR engine timeout flake in `backend/app/analysis/ocr_engine.py` by increasing default `timeout_sec` from 3.0s to 10.0s for `ocr_image()` and `ocr_image_sync()`.
  - **Verification**:
    - Backend test suite: `pytest backend/tests/` -> **281/281 passing tests (100%) in 32.06s** (including 9 new tests in `test_phase27_doctor_and_benchmarks.py`).
    - Frontend build: `tsc -b && vite build` -> **0 errors** in 7.18s (`dist/assets/index-DGw2ep-B.js 1,077.46 kB`).
    - Playwright Chromium visual audit: `node scripts/verify_phase27_ui.cjs` -> **0 errors, 0 overflow at 1440×900**, with visual artifact saved to `phase27_tracks_ui.png`.

## Summary
- **Milestone v2.3 (Scaled Cluster, Queue Scheduling, PostgreSQL Multi-Tenancy & Autonomous Threat Harvester — Phase 26)**:
  - **Multi-Lane Priority Task Queue (`task_queue.py`)**: 3 priority lanes (`HIGH`, `NORMAL`, `BATCH`), strict priority dispatching (HIGH -> NORMAL -> BATCH), FIFO ordering within lanes, concurrency throttling with `max_concurrent_workers`, and clean task cancellation.
  - **Pre-Warmed MicroVM Standby Pools (`vm_pool.py`)**: Pre-warmed standby microVM instances for 5 profiles (`linux_alpine`, `linux_ubuntu`, `windows_10`, `linux_mips`, `linux_arm64`) delivering sub-500ms time-to-detonation (averaging 320ms) with automated slot acquisition and recycling.
  - **Enterprise RBAC & Multi-Tenancy (`rbac.py`, `multitenancy.py`)**: 3-tier role authorization (`admin`, `analyst`, `auditor`), scoped API key lifecycle (`ow_live_...`), SHA-256 digest hashing, per-minute rate limiting quotas, instant revocation, tenant data isolation (`tenant_id`), and SQLite WAL immutable append-only audit trail logging (`vault_audit_logs`, `vault_api_keys`, `vault_tenants`).
  - **Official Standalone Python Client SDK (`openware_sdk`)**: Standalone client library supporting synchronous `OpenWareClient` and asynchronous `AsyncOpenWareClient` for 1-line detonations, report queries, vault searching, DuckDB SQL execution, and cluster status monitoring.
  - **Autonomous 24/7 Threat Harvester (`threat_harvester.py`)**: Continuous threat intelligence feed crawler (MalwareBazaar & ThreatFox), automatic deduplication against Threat Vault records, architecture/file-type auto-triage, and background batch queue enqueuing with deterministic offline mock fixtures (`use_mock_feed=True`).
  - **Frontend Cluster Dashboard (`ClusterDashboardView.tsx`, route `/tools/cluster`)**: Pre-warmed microVM pool gauges, priority queue lane depth cards, Threat Harvester controls & live sample table, enterprise API key management table with token generator modal, and immutable audit log stream. Navigation rail integrated with 56px collapsed layout and 0 horizontal overflow at 1440×900.
  - **Verification**: Fixed preflight triage timing test flake (`test_tiered_pipeline_and_memory.py`), 100% backend pytest suite passing (`272/272` tests passing), clean frontend build, and Playwright Chromium visual audit verified at `1440×900` with 0 console errors, 0 page errors, and 0 overflow (`scripts/verify_phase26_ui.cjs`).

## Summary
- **Milestone v2.2 (Multi-Architecture & IoT Hardware Sandbox — Phase 25)**:
  - **Multi-Arch ELF Classifier (`multiarch.py`)**: Automatic identification and profile resolution for ARM32 (`linux_arm`), ARM64 (`linux_arm64`), MIPS MSB (`linux_mips`), MIPS LSB (`linux_mipsel`), x86 32-bit (`linux_x86`), and x86_64 (`linux_alpine`).
  - **Multi-Arch QEMU Runner (`multiarch_runner.py`)**: Dynamic system vs user-mode binary resolution, machine/CPU flag synthesis (`malta` / `24Kf` for MIPS, `virt` / `cortex-a15` for ARM), and clean-room synthetic execution fallback.
  - **IoT Botnet Simulation Harness (`botnet_harness.py`)**: Rootless async listeners for Telnet honeypot (ports 23/2323) with top 25 Mirai credentials dictionary, Mirai CNC binary challenge responder and DDoS flood decoder, Gafgyt IRC sink, Mozi DHT sink, and stage-2 downloader URL carving.
  - **Frontend Integration**: Real-time ELF triage badge in `SampleUploadModal.tsx`, 1-click Mirai MIPS sample, dedicated `[ IoT / Botnet ]` tab (`BotnetDeckView.tsx`) in `CausalityDeck.tsx`, and IoT Hardware & Botnet Intelligence card in `ReportView.tsx`.
  - **Verification**: `257/257` pytest suite passing (`test_phase25_multiarch_iot_sandbox.py`), frontend built cleanly in 2.67s, and Playwright UI verification passed at `1440×900` with 0 console errors, 0 page errors, and 0 horizontal overflow.  

## Summary
- **Milestone v2.1 (Volatility 3 Memory Forensics & Auto Rule Synthesis — Phase 24)**:
  - **Memory Dump Capture (`MEM-01`)**: Implemented `backend/app/hypervisor/memory_dump.py` with QMP `dump-guest-memory` execution and synthetic physical RAM generator embedding ELF64 headers, DKOM process descriptors, unbacked RWX VADs, socket structures, and hooked SSDT entries.
  - **Volatility 3 Forensic Engine (`VOL3-01`)**: Built `backend/app/analysis/volatility_engine.py` unmasking DKOM unlinked processes (`pslist` vs `psscan`), unbacked executable memory regions (`malfind`) with pure-Python x86/x64 instruction disassembler and hex viewer, network socket extraction (`netscan`), and SSDT hook detection (`ssdt`).
  - **Temporal Memory Diffing Engine (`DIFF-02`)**: Created `backend/app/analysis/memory_diff.py` calculating segment diffs between $T_1 \leftrightarrow T_2$, newly allocated regions, modified code, newly injected RWX pages, and Shannon entropy surges (>1.5 delta) indicating runtime malware unpacking (`UNPACKING_DETECTED`).
  - **Automated Rule Synthesizer (`RULE-01`)**: Built `backend/app/analysis/rule_synthesizer.py` compiling Sigma YAML v2 (LOLBins, arguments, parent-child chains), YARA (carved shellcode, malfind patterns, strings), and Suricata IDS alerts (outbound C2 sinks, beaconing). Benchmarks candidate rules against a built-in 50+ process benign corpus (`BENIGN_CORPUS`) enforcing `< 2% false positive rate` validation.
  - **Purple-Team Mode (`PURPLE-01`)**: Built `backend/app/analysis/purple_team.py` with 11-technique Atomic Red Team benchmark catalog (`T1059.001`, `T1082`, `T1562.001`, `T1003.001`, `T1547.001`, `T1071.001`, `T1048.003`, `T1490`, `T1055.001`, `T1070.004`, `T1218.011`), telemetry correlation, and coverage percentage scoring.
  - **Frontend Integration**: Added `[ Memory ]` tab in `CausalityDeck.tsx` (hotkey `9`, `MemoryForensicsView.tsx`), `RuleSynthesisModal.tsx` in Cockpit and Forensic Dossier (`ReportView.tsx`) with 1-click "Test in Retro-Hunter ⚡", and dedicated ATT&CK Purple Team view (`PurpleTeamView.tsx`, route `/tools/purple-team`).
  - **Verification**: `248/248` pytest unit & integration tests passing (`test_phase24_volatility_memory_rules.py`). Headless Playwright visual audit at `1440×900` passing with 0 errors and 0 overflow (`scripts/verify_phase24_ui.cjs`).
 mode.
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
