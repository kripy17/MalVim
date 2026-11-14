# OpenWare Project Roadmap

> **Authoritative Long-Term Reference**: See [`docs/MASTER_ROADMAP.md`](../docs/MASTER_ROADMAP.md) for the complete 19-phase architecture specification and Cross-Cutting Tracks A–C. Below is the sequentially reconciled phase ledger preserving Phases 1–17 without renumbering ambiguity and mapping all remaining master backlog onto **Phases 18–27**.

---

## Completed Phases Ledger (Phases 1–18)

| Phase | Milestone | Master Ref | Commit SHA | Core Summary | Status |
|---|---|---|---|---|---|
| **Phases 1–10** | Baseline v0.x | Master Phases 1–10 | `b1f996c` (through OCR/Provenance) | QEMU/KVM microVMs, VirtIO Netlink + Windows Sysmon/pe-sieve agents, HTTPS MitM Proxy, CAPA + FLOSS + RAT decoders, honeytokens/canaries, time-travel scrubber, Threat Vault (`vault.db`), keyframe OCR, score provenance, blind spots, Cobalt Strike 1768 parser | Completed ✓ |
| **Phase 11** | Baseline UI Modularity | Master Track A | `bf971cf`–`9c24219` | Modular multi-view React routing, auto-collapsing Navigation Rail, persistent bottom telemetry bar, interactive modal suite | Completed ✓ |
| **Phase 12** | **v1.1** | — | `27755a9` | Full 1:1 ANY.RUN visual parity across `/welcome`, `/vault`, `/sandbox`, `/report`, `/tools/cyberchef`; zero-mock purge; 181/181 pytest | Completed ✓ |
| **Phase 13** | **v1.2** | — | `76e3c25` | Air-gapped `@fontsource/*` self-hosted fonts, single-port FastAPI SPA serving on port 8000, `./scripts/dev.sh --prod` | Completed ✓ |
| **Phase 14** | **v1.3** | — | `2dd3e55` | Parameterized multi-OS live detonation CLI (`scripts/execute_live_detonation.py`), guest image preflight checks, live Alpine & Ubuntu runs | Completed ✓ |
| **Phase 15** | **v1.4** | — | `c794c54` | Authentic browser download pipelines for JSON, HTML, PCAP, STIX 2.1/CSV IOCs, and defanged `.malware` sample exports | Completed ✓ |
| **Phase 16** | **v1.5** | — | `827503c` | Windows 10 live detonation validation (`eicar.com`), Q35/Hyper-V flags, Sysmon XML & pe-sieve suite, vault archival | Completed ✓ |
| **Phase 17** | **v1.6 – v1.6.2** | — | `51e61ea`, `6e5a242` | Server-side PDF dossier (`report.pdf` via Chromium + ReportLab fallback), cold Vault reconstruction hardening, complete cockpit/drawer/modal de-mocking, layout parity (`184/184` pytest pass) | Completed ✓ |
| **Phase 18** | **v1.7** | Master Phases 10–11 Closure | `b897e04` | `-usb -device usb-tablet`, QMP `stop`/`cont`/`savevm`/`loadvm`/`system_reset` + bidirectional VirtIO guest shell, `VncDeck` Screen/Terminal tabs & VM controls, clean-room MIT YAML `SigmaEngine`, TLS JA3 fingerprinting, DoH/DoT/QUIC evasion blocking/detection (`190/190` pytest pass) | Completed ✓ |
| **Phase 19** | **v1.8** | Master Phase 12 | Current | Email forensic parser (.eml, .msg, SPF/DKIM/DMARC, hop graph, safe defanging), Quishing & HTML Smuggling (redirects, form harvesters, favicon MurmurHash3, base64 payload carving), Password Archive & Container Harness (.zip, .7z, brute-force dict, MOTW bypass T1553.005), LNK parser (MS-SHLLINK binary, Tracker NetBIOS ID, LOLBins, whitespace padding, icon spoofing), Document Exploit Triager (Office macros, auto-exec hooks, RTF CVE-2017-11882, PDF /JavaScript /Launch), preflight & secondary payload wiring, /api/v1/analysis/* REST endpoints (`206/206` pytest pass, 0 overflow at 1440x900) | Completed ✓ |

---

## Active & Planned Phases Ledger (Phases 20–27)

*Next Up: **Phase 20** (Milestone v1.9 — Master Phase 13: Protocol Simulation & Interactive C2 Emulation).*

### Phase 20 (Milestone v1.9 — Master Phase 13: Protocol Simulation & Interactive C2 Emulation) — Planned
- Fake SMTP, IRC, FTP, SMB, and raw TCP sinks; DNS tunneling C2 decoder (`TXT`/`NULL`/`MX`).
- Tor / SOCKS5 transparent isolated egress gateway (`hidden_services`).
- Live scriptable Python C2 responder, PCAP replay engine, and JA3/JA4/URI C2 framework fingerprinter (Cobalt Strike, Sliver, Havoc, Metasploit, Mythic).

### Phase 21 (Milestone v1.10 — Master Phase 14: DuckDB Telemetry, OCSF/ECS & SOAR Bundles) — Planned
- In-process DuckDB + Parquet telemetry engine with interactive UI SQL Hunt Bar.
- OCSF & ECS telemetry normalization schemas for zero-transform SIEM export.
- Signed/encrypted `.openware` portable case bundles (100% SHA-256 round-trip integrity), MISP/OpenIOC exports, Wazuh/Elastic/Splunk/TheHive/Cortex forwarders, and timeline analyst annotation track.

### Phase 22 (Milestone v1.11 — Master Phase 15: Threat Intel Pivots, Similarity & OpenWare MCP) — Planned
- Official OpenWare MCP server (`openware_search_vault`, `openware_get_session_telemetry`, `openware_get_process_tree`).
- Malpedia catalog/alias normalization, 1-click VirusTotal/MalwareBazaar/ThreatFox/OTX/Shodan/AbuseIPDB/URLhaus pivots.
- Imphash, `SSDEEP`, `TLSH`, and ordered ATT&CK sequence similarity hashes + <1s Vault cross-pivot search across 500+ runs and global PID click-to-filter.

### Phase 23 (Milestone v2.0 — Master Phase 16: Mid-Run Forking & Differential Detonation) — Planned
- Snapshot-based mid-run branching (`T` -> $N$ parallel child forks), differential detonation comparison matrix (Admin vs Standard, US vs CIS locale), retroactive Vault Sigma/YARA hunting, and experimental QEMU `-icount rr`.

### Phase 24 (Milestone v2.1 — Master Phase 17: Volatility 3 Forensics & Auto Rule Synthesis) — Planned
- Volatility 3 keyframe memory analysis (`pslist` vs `psscan`, `malfind`, `netscan`, SSDT hooks), $T_1 \leftrightarrow T_2$ segment diffs.
- Automated candidate Sigma/YARA/Suricata rule synthesis validated against the benign corpus, plus Atomic Red Team Purple-Team coverage mode.

### Phase 25 (Milestone v2.2 — Master Phase 18: Multi-Arch & IoT Hardware Sandbox) — Planned
- Cross-architecture QEMU emulation for ARM, ARM64, MIPS, and x86 ELF binaries with Mirai/Gafgyt/Mozi IoT botnet sinks.

### Phase 26 (Milestone v2.3 — Master Phase 19: Scaled Cluster, PostgreSQL Multi-Tenancy & Harvester) — Planned
- Redis/NATS VM pool task queue, PostgreSQL multi-tenancy with RBAC & audit logging, OpenAPI v3 + Python SDK, and 24/7 MalwareBazaar/ThreatFox Threat Harvester.

### Phase 27 (Milestone v2.4 — Cross-Cutting Engineering Tracks A–C) — Planned
- WebGL force-directed behavior graph (5,000+ nodes), 100k+ row virtualized syscall trace table, `Ctrl+K` command palette.
- Checksummed `guest/build_ubuntu.sh` & `guest/build_windows.sh`, `openware doctor` diagnostics CLI, 50+ sample benign corpus (<2% FP benchmark), and 3–5 long-form SOC write-ups.
