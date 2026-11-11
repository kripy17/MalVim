# OpenWare Master Architecture & Engineering Roadmap

**Status**: Phases 1–6 Completed | Phases 7–19 Grouped into Milestones v1.0, v1.5, v2.0  
**License & Integrity**: 100% Clean-Room MIT | Zero GPL Code | 100% Authentic Telemetry (Zero Canned Mocks)

---

## 1. Product Positioning & Core Tenets

OpenWare (formerly MalVim) is an offline-first, interactive dynamic malware analysis workbench. The goal is not to compete with cloud multitenancy, but to excel structurally where a local, bare-metal tool dominates:
1. **Private by Default**: Samples and sensitive internal artifacts never leave the host machine or air-gapped lab.
2. **Interactive Hypervisor**: Live sub-second VM control, live terminal PTY, visible console output, and live C2 response editing.
3. **Replayable & Deterministic**: Sub-20ms COW snapshots, instant rollbacks, mid-run forking, and retroactive rule hunting over stored runs.
4. **100% Honest & Explainable**: Zero synthetic mock feeds. Every verdict includes granular score provenance and explicit coverage blind-spot reporting.
5. **Actionable Detection Output**: Dynamic behavior automatically generates validated Sigma, YARA, and Suricata rules tested against a benign corpus.

---

## 2. Milestone Architecture Overview

| Milestone | Target Phases | Core Theme & Scope |
| :--- | :--- | :--- |
| **Completed** | **Phases 1–6** | QEMU KVM Engine, In-Guest Agents, HTTPS MitM Proxy, Time-Travel Scrubber, Threat Vault, De-AI Cockpit. |
| **Milestone v1.0** | **Phases 7–11** | **Safe, Evasion-Resistant, Explainable Single-Host Sandbox with Interactive Cockpit**. |
| **Milestone v1.5** | **Phases 12–15** | **Phishing & Complex File Harnesses, Protocol Simulation, Threat Intel Pivots, & SOAR Reporting**. |
| **Milestone v2.0** | **Phases 16–19** | **Mid-Run Forking, Volatility Memory Forensics, Auto Rule Generation, Multi-Arch, & Scaled Pipeline**. |

---

## 3. Completed Engine & Workbench (Phases 1–6)

- [x] **Phase 1: Engine Core & Dual-Deck Cockpit**:
  - QEMU COW snapshots (<20ms reset), VirtIO Netlink `cn_proc` guest agent, rootless SLIRP network sinks (`restrict=on`).
  - 5 native RAT config decoders (Remcos, AgentTesla, RedLine, AsyncRAT, Warzone).
  - 15-rule Suricata IDS engine, headless CLI (`scripts/malvim` / `openware`).
- [x] **Phase 2: Deep Windows Detonation & In-Guest SOC Tooling**:
  - Unattended Windows provisioning harness (`autounattend.xml`), Red Hat VirtIO storage & network driver injection.
  - Complete Defender, SmartScreen, and UAC neutralization (`provision_neutralize.ps1`).
  - SwiftOnSecurity Microsoft Sysmon integration (`sysmonconfig-export.xml`), multi-format dispatcher (`.exe`, `.dll`, `.ps1`, `.vbs`, `.docm`).
  - `pe-sieve64.exe` & `autorunsc.exe` staging, dedicated "Registry & Persistence" cockpit tab.
- [x] **Phase 3: HTTPS C2 Decryption & Deep Static Intelligence**:
  - Mandiant `capa` static capability triager (21 rules, cyan `[CAPA]` badges across ATT&CK matrix).
  - Transparent HTTPS MitM proxy (`mitm_proxy.py`) with on-the-fly 2048-bit Root CA minting (`ca_manager.py`) and guest trust injection.
- [x] **Phase 4: Visual Time-Travel Playback Scrubber**:
  - Interactive bottom transport bar (`PlaybackScrubber.tsx`) with 0.1s resolution slider.
  - Category event heatmap track (`process`, `network`, `registry`, `keyframe`).
  - Synchronous time-slicing across process tree DAG, event log, and nearest desktop keyframe replay.
- [x] **Phase 5: Multi-User Lab & Automated SOAR Integrations**:
  - Persistent SQLite Threat Vault (`~/.malvim/vault.db`) in WAL mode with fast search index.
  - 1-click session rehydration into the analyst cockpit.
  - Automated webhook dispatcher (`webhooks.py`) for Slack, Discord, and generic SIEM endpoints.
- [x] **Phase 6: Enterprise Design & Real-Time Honest UI Overhaul**:
  - Purged all canned mock datasets (`mockFeed.ts`, -548 lines deleted). 100% authentic live telemetry.
  - Test database isolation (`conftest.py` autouse fixture), analyst hotkeys (`1`–`6`, `Ctrl+U`, `Ctrl+B`, `Space`).
  - **141 / 141 backend unit & integration tests passing (100%)**.

---

## 4. Milestone v1.0: Safe, Evasion-Resistant Sandbox & Interactive Cockpit

### Phase 7: Sandbox Safety, Host Hardening, & Honeytoken Defense
*The guest VM must be treated as hostile code executing against host parsers, QEMU devices, and local networks.*
- [ ] **In-Guest Honeytokens (Zero-FP Credential Stealer Trap)**:
  - Pre-populate guest with decoy high-value assets:
    - Fake Chrome/Firefox cookies & saved passwords (`admin_fin@corp.internal`).
    - Decoy SSH keypair (`~/.ssh/id_rsa`).
    - Fake cryptocurrency wallet (`wallet.dat`) and fake AWS credentials (`~/.aws/credentials`).
  - Automatically flag any match of these honeytokens in decrypted outbound MitM HTTPS traffic or raw socket egress as **100% conclusive proof of infostealer exfiltration**.
- [ ] **Ransomware Canary Traps & Signal Engine**:
  - Deploy monitored decoy documents in `Desktop` and `Documents` (`payroll_2026.docx`, `financials.xlsx`).
  - Active detection of mass file renames (`.locked`, `.crypted`, `.enc`), sudden file entropy jumps ($>7.5$), and volume shadow copy deletion attempts (`vssadmin delete shadows`, `wmic shadowcopy`).
- [ ] **Threat Model Document**: Formal threat model documenting VM escape boundaries, VirtIO agent IPC validation, path traversal defenses, and MitM proxy parser safety.
- [ ] **QEMU Process Isolation**:
  - Run hypervisor unprivileged with `-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`.
  - Minimal device profile: disable unused buses, sound cards, and parallel ports.
  - Strict host-clipboard air-gap: clipboard bridge is disabled by default; sync only on explicit analyst action.
- [ ] **Default-Deny Host Egress & Rate Limiting**:
  - Strict firewall rules isolating QEMU tap/slirp from the host's private RFC 1918 LAN and loopback.
  - Packet and connection rate-limiters preventing guest malware from executing outbound DoS or LAN worm propagation.
  - Per-run configurable egress modes: `Sinkhole Only` (isolated loopback sinks), `Simulated Services` (fake DNS/HTTP/SMTP), or `Live Egress via Proxy`.
- [ ] **Emergency Panic Kill Switch**: Physical UI button and hotkey (`Ctrl+Shift+K`) that instantly SIGKILLs the hypervisor and tears down network interfaces in <10ms.
- [ ] **Cgroups v2 Resource Enforcement**: Per-session CPU quota (max 200%), RAM cap (max 4096MB), and disk I/O limits to prevent host freezing.
- [ ] **Defanged Artifact Extraction**: All files dropped or extracted from the guest are automatically renamed with `.malware` extensions, have execute bits stripped (`chmod 0644`), and paths sanitized against directory traversal (`../../`).
*Exit Criteria*: Published threat model document, zero fuzz crashes over 1M iterations, and automated test proving a LAN-scanning test payload is dropped.

---

### Phase 8: Telemetry Foundation, Process Observability, & Visible Screen HUD
- [ ] **Tiered Analysis Pipeline (Sub-Second Triage -> Heavy VM Detonation)**:
  - 3-second rapid pre-flight triage using static analysis, Mandiant `capa`, and FLOSS string deobfuscation before spinning up the heavy hypervisor.
  - Displays initial IOCs and capability badges instantly while the VM warms up.
- [ ] **Visible Screen Execution Streaming (ANY.RUN-Grade Display)**:
  - Pipe sample `stdout` and `stderr` directly to `/dev/tty1` (the visible screen) with an active ASCII header:
    `>>> [OPENWARE] Launching: sample.sh (PID: 1950) <<<`
  - In GUI mode, auto-spawn a visible terminal window (`cmd.exe` or `xterm`) on the desktop (`DISPLAY=:0`) so the analyst watches script output and downloads print live.
- [ ] **Script Deobfuscation & AMSI Multi-Layer Tracing**:
  - Intercept and peel obfuscated PowerShell, JScript, and VBScript through Windows AMSI and Event 4104 ScriptBlock logging.
  - Multi-stage "Peel View": displays raw obfuscated command -> Layer 1 decoded Base64 -> Layer 2 decrypted payload.
- [ ] **Chronological WinAPI & Syscall Call Trace**:
  - Linux: High-performance eBPF tracing (`execve`, `openat`, `connect`, `mmap`, `ptrace`) with zero ptrace latency.
  - Windows: Unified Sysmon + ETW (`Kernel-Process`, `Kernel-File`, `Kernel-Network`, PowerShell 4104 ScriptBlock logging).
  - Formatted sequential execution trace per PID: `Timestamp -> API / Syscall -> Arguments -> Return Code -> Module`. Top 200 security-relevant APIs decoded.
- [ ] **Live Process Stdout & Stderr Console**: Dedicated interactive console tab inside the Process Inspector drawer showing live raw console output.
- [ ] **Process Virtual Memory Map & RWX Segment Visualizer**:
  - Full virtual memory address breakdown per PID: Stack, Heap, Mapped, Private.
  - Automatic tagging of dangerous `RWX` (Read-Write-Execute) and RX-unbacked memory regions.
  - Automatic memory dump triggered upon `VirtualProtect` / `NtProtectVirtualMemory` transitions to executable memory, followed by automatic `pe-sieve` and YARA scanning.
- [ ] **Filesystem & System Persistence Diff**:
  - Clean pre-execution vs post-detonation system diff: autorun registry keys, scheduled tasks, services, WMI subscriptions, and filesystem additions.
- [ ] **Recursive Detonation Queue**:
  - Automatically identifies dropped secondary payloads (droppers, unpacked DLLs, batch scripts) and provides 1-click submission as a linked child detonation.
*Exit Criteria*: For a benchmark set of 20 real-world samples, the API trace, memory map, and system diff populate completely with documented data sources.

---

### Phase 9: Anti-Evasion Hardening & Static OSINT Triager
*Moved to v1.0. If malware detects the hypervisor and terminates silently, analysis fails.*
- [ ] **FLOSS (FireEye Labs Obfuscated String Solver)**:
  - Deobfuscates stack strings, tight loops, and decoded byte sequences directly in the static analysis tab.
- [ ] **Embedded CyberChef Analyst Workbench**:
  - Slide-out analyst utility drawer with an embedded, offline CyberChef instance for ad-hoc decoding (Base64, XOR, Gzip, Hex, Regex) without leaving OpenWare.
- [ ] **Hypervisor Fingerprint Neutralization**:
  - Mask the CPUID hypervisor present bit (`hv_vendor_id=null`).
  - Dell OptiPlex / AMI SMBIOS strings (custom manufacturer, model, serial, BIOS date).
  - Randomized MAC address with legitimate vendor OUI (replace standard QEMU `52:54:00`).
  - Randomized disk serials and masked SCSI model names (eliminate `QEMU HARDDISK` strings).
  - Scrub in-guest registry keys, VirtIO device naming strings, and known sandbox driver artifacts (using Check Point Evasions and Unprotect.it checklists).
- [ ] **Precision Time & Sleep-Bomb Acceleration**:
  - Intercept `NtDelayExecution` and sleep functions to fast-forward long wait loops without losing telemetry integrity.
  - Synchronize RDTSC and wall-clock time deltas to prevent timing-evasion detection.
- [ ] **Realistic Pre-Populated Operating Environment**:
  - Realistic browser history, cookies, and bookmarks (Google, GitHub, LinkedIn, news outlets).
  - Decoy user documents in `Desktop`, `Documents`, and `Downloads` (invoices, spreadsheets, resumes) with realistic timestamps.
  - Standard third-party software artifacts (Chrome, Spotify, VLC, Microsoft Office).
  - Spoofed battery status (`GetSystemPowerStatus`), realistic CPU core counts, randomized disk volumes, and 48-hour system uptime.
  - Configurable locale, keyboard layout, and timezone profiles (preventing evasion by CIS-locale-checking malware).
- [ ] **Synthetic "Ghost User" Activity Daemon**:
  - In-guest background daemon executing natural Bezier mouse movements, random window clicks, document scrolling, and realistic typing intervals.
- [ ] **Evasion Diagnostics & Scorecard**:
  - Intercepts and flags anti-analysis checks performed by the sample (CPUID checks, RDTSC delta timing, VM registry enumeration, debugger detection).
  - Maps evasion attempts directly to MITRE ATT&CK `T1497 (Virtualization/Sandbox Evasion)`.
  - Dedicated "Evasion Resistance Scorecard" displaying how aggressively the sample probed the environment.
*Exit Criteria*: Pafish and al-khaser VM detection suites report clean/undetected, and sleep-bombing test samples trigger payloads within the run window.

---

### Phase 10: Detection Engine, Scrubber OCR, & Explainable Verdicts
- [ ] **Automated Keyframe OCR (Tesseract Engine)**:
  - Executes Tesseract OCR across all desktop keyframe screenshots captured during playback scrubbing.
  - Makes the visual playback track text-searchable (enables finding ransom notes, fake error messages, UAC prompts, and text inside non-text windows).
- [ ] **Native Sigma Rule Engine**:
  - Evaluates Sigma rules in real time against Sysmon, ETW, and Linux Netlink/eBPF telemetry.
  - Full compatibility with SigmaHQ core repository rules; support for custom local rule sets.
- [ ] **YARA-X & YARA Scanning Engine**:
  - Fast Rust-based YARA-X scanning of original payloads, dropped secondary files, and in-memory carved process dumps.
  - Support for community rule packs (signature-base, YARA-Forge) with version pinning.
- [ ] **Suricata IDS Integration with ET Open**:
  - Upgrade default 15-rule engine to support the full Emerging Threats Open rule set.
  - JA3, JA3S, and JA4+ TLS fingerprinting, DGA heuristic scoring, and automatic stream file carving.
- [ ] **DoH & Encrypted DNS Interception**:
  - Intercept or block well-known DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) providers so malware cannot bypass local DNS sinks.
  - Block QUIC/HTTP3 by default to force standard inspectable TCP fallback.
- [ ] **TLS Pinning Detection & Frida Bypass**:
  - Detect when sample TLS handshakes fail due to certificate pinning; surface as a high-visibility warning.
  - Optional feature-flagged Frida hook script to bypass standard WinINet/OpenSSL pinning.
- [ ] **Config Extractor Plugin Interface & Didier Stevens 1768**:
  - Python plugin architecture for RAT/stealer decoders (compatible with malduck / dc3-mwcp parsers).
  - Cobalt Strike beacon parser (1768.py / Didier Stevens) extracting watermark, C2 public keys, sleep/jitter, and HTTP headers.
- [ ] **Mathematical Score Provenance & Explainable Verdict**:
  - Transparent 0–100 threat score breakdown: clicking the score displays an exact itemized list of rule points, event triggers, and weights.
- [ ] **Coverage Blind-Spot Strip**:
  - First-class UI status strip reporting unobserved behaviors: `Sleep Skipped`, `VM Check Executed`, `C2 Unresponsive`, `Pinning Blocked`, `Timeout Reached`.
*Exit Criteria*: 100% of score points are mathematically accounted for in the UI, and false-positive rate on a 50-sample benign corpus is <2%.

---

### Phase 11: Interactive Analyst Desktop & VM Control Harness
- [ ] **Streamlined 3-OS Matrix**:
  - `[ 🐧 Alpine Linux CLI ]` (~100MB, 3s boot, minimal CLI testing).
  - `[ 🐧 Linux Desktop (XFCE GUI) ]` (~700MB, 6s boot, 400MB RAM, browser for URL phishing & desktop Linux threats).
  - `[ 🪟 Windows 10 Pro / LTSC (Sysmon & Office) ]` (The definitive Windows target for 90% of malware).
  - `[ 🪟 Windows 11 Enterprise ]` (Optional secondary target for modern OS security features).
- [ ] **1:1 Absolute Mouse Tracking (`usb-tablet`)**:
  - Hardware QEMU `-device usb-tablet` configured by default: zero cursor offset, zero lag between host and guest pointers.
- [ ] **In-Browser Web Terminal (PTY) Tab**:
  - Direct shell tab alongside noVNC: type bash/PowerShell commands with full terminal emulation and zero focus lag.
- [ ] **Bidirectional Clipboard & Text Injection Bridge**:
  - `[ 📋 Paste to VM ]` action allowing analysts to inject strings, URLs, and commands into the guest securely.
- [ ] **Interactive VM Action Bar**:
  - Quick-command input below canvas: execute ad-hoc commands via the VirtIO agent (`whoami`, `netstat -tlpn`).
  - Windows hotkey triggers: `Task Manager (Ctrl+Shift+Esc)`, `Run (Win+R)`, `Alt+Tab`, `Ctrl+Alt+Del`.
  - Hypervisor state controls: `[ ⏸ Pause / Resume ]`, `[ 💾 Save Checkpoint ]`, `[ ⏪ Revert Checkpoint ]`, `[ 🔄 Reboot ]`.
*Exit Criteria*: All controls functional across Alpine, Ubuntu, and Windows, with verified zero pointer offset at 1080p and 1440p resolutions.

---

## 5. Milestone v1.5: Phishing, Protocols, Threat Intel, & Reporting

### Phase 12: Phishing, Email, & Complex File Harnesses
- [ ] **Email Threat Ingestion (`.eml`, `.msg`)**:
  - Visual header parser, SPF/DKIM/DMARC status, hop-relay path graph.
  - Attachment extractor and embedded URL crawler.
- [ ] **Advanced URL & Phishing Triager**:
  - Full HTTP redirect chain visualizer with per-hop screenshots.
  - Credential harvest form detector (target POST URL, input fields).
  - QR Code ("Quishing") extractor from images/PDFs.
  - HTML Smuggling detector (decodes Base64/Blob downloads).
  - Favicon hashing for phishing kit clustering.
- [ ] **Password-Protected Archive Unpacker**:
  - Automatic brute-forcing against common passwords (`infected`, `malware`, `1234`, `password`) and text parsed from email bodies.
  - Recursive unpacking for `.zip`, `.7z`, `.rar`, `.cab` with zip-bomb safeguards.
- [ ] **Container & Disk Image Harness**:
  - Auto-mounts `.iso`, `.vhd`, `.img` disk images to reproduce Mark-of-the-Web (MOTW) bypass vectors.
- [ ] **LNK Shortcut Parser**:
  - Extracts target path, arguments, working directory, icon spoofing, and machine serial metadata.
- [ ] **Document & Exploit Triager (oletools & Didier Stevens Pipeline)**:
  - Office documents: `oletools` (`olevba`, `oleid`, `mraptor`, `rtfobj`) pipeline for VBA macro auto-extraction, DDE commands, RTF equation editor exploits (`CVE-2017-11882`), and `.xll` add-ins.
  - PDF: Didier Stevens' `pdfid` and `pdf-parser` for embedded JavaScript and `/Launch` action execution monitoring.
  - Script handlers: `.msi`, `.hta`, `.js`, `.wsf`, `.jar`, ClickOnce, PyInstaller, and AutoIt unpackers.
*Exit Criteria*: Verified detonation and extraction for one representative sample of each supported file type.

---

### Phase 13: Protocol Simulation & Interactive C2 Emulation
- [ ] **Fake Services Daemon**:
  - SMTP sink capturing outbound credential-stealer emails (subject, sender, body, attachments).
  - Simulated IRC, FTP, SMB, and raw TCP botnet handlers.
- [ ] **DNS Tunneling C2 Engine**:
  - Decodes covert C2 data channeled inside DNS TXT, NULL, and MX query answers.
- [ ] **Tor / SOCKS5 Transparent Egress Gateway**:
  - Isolated per-session egress tunnel for malware communicating exclusively with `.onion` hidden services.
- [ ] **Live Scriptable C2 Responder**:
  - Analyst can write custom Python request/response handlers in the UI during an active run to feed commands to an implant.
- [ ] **PCAP Replay Engine**:
  - Replays previous C2 network traffic against newly submitted variants.
- [ ] **C2 Framework Fingerprinter**:
  - Identifies Cobalt Strike, Sliver, Havoc, Metasploit, and Mythic based on JA3/JA4, certificates, URI patterns, and beacon headers.
*Exit Criteria*: Successfully interact with and task 3 distinct C2 families via the scriptable responder.

---

### Phase 14: Forensic Reporting, DuckDB Telemetry, & SOAR Integrations
- [ ] **DuckDB + Parquet Columnar Telemetry Engine**:
  - In-process DuckDB database storing per-session event streams in Parquet format.
  - Sub-millisecond SQL queries over millions of events (`SELECT process, count(*) FROM events GROUP BY 1`).
  - Interactive SQL hunt bar in the UI for ad-hoc analytical queries.
- [ ] **Telemetry Schema Normalization (OCSF / ECS)**:
  - Normalize all hypervisor, Sysmon, and network telemetry into Open Cybersecurity Schema Framework (OCSF) and Elastic Common Schema (ECS).
  - Enables direct export into SIEMs (Splunk, Elastic, Sentinel) without custom transformation scripts.
- [ ] **Multi-Format Forensic Reports**: Canonical JSON, self-contained interactive single-file HTML report (includes embedded scrubber), PDF, and Markdown.
- [ ] **Signed Case Bundles (`.openware`)**:
  - Single encrypted/signed archive containing all telemetry, PCAP, screenshots, memory dumps, and analyst notes, importable into any OpenWare instance.
- [ ] **Threat Intel Standard Exports**: STIX 2.1 JSON bundles, MISP events, OpenIOC XML, and CSV indicators.
- [ ] **SIEM & SOAR Forwarders**: Wazuh, Elastic, Splunk, TheHive, Cortex analyzers, and webhooks.
- [ ] **Analyst Annotation Track**: Pinned markdown notes attached to timeline timestamps and desktop keyframes, rendered directly in the final report.
*Exit Criteria*: A full case bundle round-trips (export -> wipe -> import) with 100% identical SHA-256 telemetry hashes.

---

### Phase 15: Threat Intel Pivots, Vault Search, & OpenWare MCP Server
- [ ] **OpenWare Model Context Protocol (MCP) Server**:
  - Official MCP server exposing OpenWare Threat Vault tools (`openware_search_vault`, `openware_get_session_telemetry`, `openware_get_process_tree`).
  - Allows local LLM coding and SOC agents to query forensic runs with exact timestamp and event ID citations.
- [ ] **Malpedia Threat Actor & Family Normalization**:
  - Standardizes malware family identification against the official Malpedia catalog and alias library.
- [ ] **1-Click External Threat Intel Pivots**:
  - Hashes: VirusTotal (`VT ↗`), MalwareBazaar (`MB ↗`), ThreatFox (`TF ↗`), AlienVault OTX.
  - IP Addresses: Shodan (`Shodan ↗`), AbuseIPDB (`AbuseIPDB ↗`), Censys (`Censys ↗`), IPinfo.
  - Domains / URLs: URLhaus (`URLhaus ↗`), WHOIS, Cisco Talos.
- [ ] **Local Threat Vault Cross-Pivot Search**:
  - Instant lookup across all historic runs for shared mutexes, JA3 hashes, C2 domains, dropped file hashes, or registry keys.
- [ ] **Fuzzy & Behavioral Similarity Hashes**:
  - Imphash, SSDEEP, TLSH, and ordered ATT&CK behavior sequence hashes for automated malware family clustering.
- [ ] **Global Process-Scoped Click-to-Filter**:
  - Clicking any PID in the Process DAG automatically isolates network traffic, registry operations, files, and timeline events across the entire cockpit.
*Exit Criteria*: Vault search completes across 500+ archived runs in under 1 second.
  - Imphash, SSDEEP, TLSH, and ordered ATT&CK behavior sequence hashes for automated malware family clustering.
- [ ] **Global Process-Scoped Click-to-Filter**:
  - Clicking any PID in the Process DAG automatically isolates network traffic, registry operations, files, and timeline events across the entire cockpit.
*Exit Criteria*: Vault search completes across 500+ archived runs in under 1 second.

---

## 6. Milestone v2.0: Deep Forensics, Multi-Arch, & Scaled Pipeline

### Phase 16: Mid-Run Forking, Differential Detonation, & Retro-Hunting
- [ ] **Mid-Run Forking**:
  - Snapshot guest disk and RAM at time $T$; spawn $N$ parallel child forks, each exploring different C2 responses, user inputs, or system dates.
- [ ] **Differential Detonation Matrix**:
  - Detonate the same sample simultaneously under different profiles (Admin vs Standard User, US vs CIS locale, Internet vs Air-Gapped) and view a side-by-side behavioral diff.
- [ ] **Retroactive Hunting**:
  - Execute newly written Sigma or YARA rules across stored memory dumps and telemetry in the Threat Vault without re-detonating.
- [ ] **Deterministic Record/Replay**: Experimental QEMU `-icount rr` instruction-level replay for TCG execution.

---

### Phase 17: Volatility 3 Memory Forensics & Auto Rule Generation
- [ ] **Volatility 3 Engine Integration**:
  - Ingests memory dumps taken at any scrubber keyframe: pslist vs psscan (unmasks hidden processes), malfind (unbacked executable code), netscan, SSDT hooks, and DLL injection.
- [ ] **Memory Segment Diff**:
  - Compares memory at $T_1$ and $T_2$, highlighting newly allocated, modified, or injected pages.
- [ ] **Automated Rule Generation Engine**:
  - Automatically synthesizes candidate **Sigma rules** (from process/registry events), **YARA rules** (from memory dumps), and **Suricata rules** (from network traffic).
  - Validates candidate rules against the Benign Corpus before presenting to the analyst.
- [ ] **Purple-Team Mode**:
  - Executes Atomic Red Team test suites inside the guest to benchmark detection coverage against ATT&CK matrices.

---

### Phase 18: Multi-Architecture & IoT Hardware Sandbox
- [ ] **Cross-Architecture QEMU Emulation**: Targets for MIPS, ARM, ARM64, and x86 Linux ELF binaries.
- [ ] **IoT Firmware & Botnet Harness**:
  - Specialized simulated environments for Mirai, Gafgyt, and Mozi botnet families with raw TCP and IRC sinks.
*Exit Criteria*: Successfully detonate a public Mirai variant on MIPS and ARM with C2 check-in capture.

---

### Phase 19: Scaled Cluster, Queue Scheduling, & 24/7 Harvester
- [ ] **Distributed Task Queue**: Redis/NATS-backed job scheduler with pre-warmed VM pools and priority lanes.
- [ ] **PostgreSQL Multi-Tenancy**: Database layer migration for enterprise teams with RBAC (Analyst, Admin, Read-Only) and audit logging.
- [ ] **Public REST API & Python SDK**: Complete OpenAPI v3 documentation and official client library.
- [ ] **Autonomous Threat Harvester**: 24/7 crawler pulling newly discovered malware from MalwareBazaar and ThreatFox for automated background detonation.

---

## 7. Cross-Cutting Engineering Tracks

### Track A: UI & Visual Design System
- **Design Tokens**: Strict Cyber Obsidian palette (`--bg-0: #0E1116`, `--bg-1: #151A22`, `--bg-2: #1C232D`, `--border: #2A3441`). Color reserved strictly for data and severity.
- **Typography**: IBM Plex Sans (13px UI base), JetBrains Mono (12px tabular numbers for hashes, hex, and logs).
- **Core Components**:
  - Segmented Score Bar with granular provenance breakdown.
  - Coverage Strip indicating analysis blind spots.
  - High-density 28px monospace tables across all views.
  - Multi-Lane Synchronized Playback Scrubber.
  - WebGL Force-Directed Behavior Graph (supports 5,000+ nodes).
  - Virtualized API call trace table (100k+ rows).
- **Accessibility & Ergonomics**: Command palette (`Ctrl+K`), analyst hotkeys (`1`–`6`, `J`/`K` navigation, `Space` play/pause), 1-click defanging.

### Track B: Engineering & Quality Assurance
- **Reproducible Guest Builds**: Scripted, checksummed base image generation (`guest/build_ubuntu.sh`, `guest/build_windows.sh`).
- **Environment Diagnostics**: `openware doctor` CLI command verifying KVM readiness, QEMU version, permissions, disk space, and seed ISO integrity.
- **Plugin Architecture**: Modular Python entry points for decoders, analyzers, and exporters.
- **Continuous Integration**: Strict linting, type checks, unit tests, fuzzing smoke tests, and end-to-end VM stub validations.

### Track C: Benchmarks, Detections, & Portfolio Artifacts
- **Benign Corpus (50+ samples)**: Clean installers, signed utilities, and benign macros used to verify a false-positive rate <2%.
- **Malware Corpus**: Reference malware suite measuring detection rate and config extraction fidelity.
- **Performance Benchmarks**: Published snapshot restore times (<20ms), boot speeds, and throughput metrics.
- **SOC Case Write-Ups (3–5 reports)**: Full-length forensic reports on real threats (phishing kit, loader, stealer, ransomware) showcasing OpenWare's investigative depth.
