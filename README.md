<p align="center">
  <img src="https://raw.githubusercontent.com/malvim-project/malvim/main/assets/banner.png" alt="MalVim Banner" width="700" onerror="this.style.display='none'"/>
</p>

# MalVim (OpenWare) — Offline-First Interactive Malware Analysis Workbench

<p align="center">
  <a href="https://github.com/malvim-project/malvim/actions"><img src="https://img.shields.io/badge/tests-475%20passed-brightgreen?style=flat-square&logo=pytest" alt="Tests"/></a>
  <a href="https://github.com/malvim-project/malvim/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="License"/></a>
  <a href="https://python.org"><img src="https://img.shields.io/badge/python-3.12-blue?style=flat-square&logo=python" alt="Python 3.12"/></a>
  <a href="https://react.dev"><img src="https://img.shields.io/badge/react-19-61dafb?style=flat-square&logo=react" alt="React 19"/></a>
  <a href="https://www.qemu.org"><img src="https://img.shields.io/badge/hypervisor-QEMU%20%2F%20KVM-orange?style=flat-square" alt="Hypervisor"/></a>
  <a href="https://mitre-attack.github.io"><img src="https://img.shields.io/badge/mitre-ATT%26CK%20v14.1-red?style=flat-square" alt="ATT&CK"/></a>
  <a href="https://gchq.github.io/CyberChef/"><img src="https://img.shields.io/badge/cyberchef-v11.6.0%20(350%2B%20ops)-purple?style=flat-square" alt="CyberChef"/></a>
  <img src="https://img.shields.io/badge/architecture-rootless%20%26%20airgapped-success?style=flat-square" alt="Offline-First"/>
</p>

<p align="center">
  <strong>The Air-Gapped, Rootless Interactive Dynamic Malware Analysis Workbench with Full SOC Parity.</strong><br/>
  Execute suspicious binaries and malicious URLs inside disposable QEMU/KVM micro-VMs, interact with the guest desktop in your browser with sub-50ms latency, resurrect dead malware with the autonomous Ghost C2 Mirage Engine, un-hollow memory into valid runnable EXEs, spring zero-false-positive Honey-Vault traps, branch execution via 400ms COW micro-checkpoints, and export Palo Alto / Fortinet firewall blocklists directly to your SOC.
</p>

---

## ⚡ Why MalVim (OpenWare)?

Modern security operations and threat intelligence teams face a painful compromise:
* **Commercial Cloud Sandboxes (ANY.RUN, VirusTotal)** leak confidential binaries, proprietary trade secrets, internal credentials, and customer data to external infrastructure and shared threat feeds.
* **Legacy Open-Source Sandboxes (Cuckoo, CAPEv2)** require root/sudo daemons, complex multi-day kernel driver setups, brittle host-only routing, and lack real-time interactive responsiveness.

**MalVim eliminates this compromise.** It delivers the interactive speed and user experience of ANY.RUN inside an entirely local, air-gapped, rootless Linux KVM architecture with complete SOC workflow parity.

---

## 📊 Enterprise SOC Parity Matrix

| Capability | **MalVim (OpenWare)** | **ANY.RUN** | **Cuckoo Sandbox** | **CAPEv2** | **Hybrid Analysis** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Air-Gapped & Offline Privacy** | **100% Local (Zero Cloud Leakage)** | ❌ Cloud SaaS (Public/Tiered) | ✅ Local | ✅ Local | ❌ Cloud SaaS |
| **Rootless Userspace KVM** | **✅ Non-root (`/dev/kvm`)** | N/A (SaaS) | ❌ Requires Root Daemons | ❌ Requires Sudo / Root | N/A (SaaS) |
| **Interactive Desktop Latency** | **✅ Sub-50ms RFB Canvas** | ✅ Web VNC | ❌ Static Video Only | ⚠️ External VNC Config | ❌ Static Screenshots |
| **Multi-Monitor Layout Engine** | **✅ Split / Max VM / Max Data / Pop-Out** | ⚠️ Fixed Split | ❌ None | ❌ None | ❌ None |
| **Direct Guest Access Bridge** | **✅ Native Loopback RDP & SSH** | ❌ Web-only | ❌ None | ⚠️ Manual Routing | ❌ Web-only |
| **Autonomous Ghost C2 Responder** | **✅ DNS Sinkhole & HTTP 200/TLS Mirage** | ❌ None | ❌ Inetsim (Static) | ⚠️ Custom Inetsim | ❌ None |
| **PE Memory Un-Hollower** | **✅ Rebuilds Raw Alignment for Ghidra** | ❌ Raw Dump Only | ❌ Raw Dump Only | ⚠️ Partial Volatility | ❌ None |
| **Automated RAT Config Buster** | **✅ AsyncRAT, AgentTesla, Remcos, etc.** | ⚠️ Cloud Paywall | ❌ Manual Signatures | ⚠️ Community Modules | ⚠️ Basic Metadata |
| **Honey-Vault Decoy Secret Trap** | **✅ Canary AWS/Chrome/KeePass (0% FP)** | ❌ None | ❌ None | ❌ None | ❌ None |
| **Anti-Analysis Evasion Radar** | **✅ Real-time Scorecard & Countermeasures**| ⚠️ Static Warnings | ❌ None | ⚠️ Basic Detection | ⚠️ Static Indicators |
| **COW Micro-Checkpoints** | **✅ < 400ms Time-Travel Branching** | ❌ Full Session Reset | ❌ None | ❌ None | ❌ None |
| **Cryptographic Deobfuscation** | **✅ Vendored GCHQ CyberChef (350+ ops)** | ❌ External Site Link | ❌ None | ❌ None | ❌ External Link |
| **Firewall EDL Blocklist Export** | **✅ Palo Alto / Fortinet / pfSense Feed** | ❌ CSV / JSON Only | ❌ None | ❌ None | ❌ None |
| **SIEM & SOAR Telemetry Dispatch** | **✅ Splunk, Elastic, Sentinel, Cortex** | ⚠️ Enterprise Tier | ⚠️ Webhook Only | ⚠️ Webhook Only | ⚠️ Enterprise API |
| **Licensing** | **✅ Clean-Room MIT License** | ❌ Proprietary SaaS | ⚠️ GPLv3 | ⚠️ GPLv3 | ❌ Proprietary |

---

## 🚀 System Architecture

```mermaid
flowchart TD
    subgraph UI["Analyst Cockpit (React 19 + TypeScript + Tailwind CSS)"]
        Layout["Layout Engine: Split 55/45 | Max VM 100% | Max Data 100% | Pop-Out Dual Screen"]
        VNC["VNC Deck: Sub-50ms RFB Canvas, Quick Commands, 400ms Checkpoints, Direct RDP/SSH"]
        Causality["Causality Deck: Process DAG, Honey-Vault Alert, RAT Config Card, HTTP Inspector"]
        Chef["GCHQ CyberChef Studio (350+ Cryptographic Operations Vendored Client-Side)"]
    end

    subgraph Host["Host Hypervisor Platform (FastAPI Single-Worker + Python 3.12 + Userspace KVM)"]
        Gateway["REST & SSE API Gateway (/api/v1/sessions, /api/v1/intel, /api/v1/vault · RBAC Enforced)"]
        Controller["Hypervisor Controller (QMP savevm/loadvm, COW qcow2 Manager)"]
        VirtioTap["VirtIO Serial Demuxer (Line-Delimited JSON Telemetry + strace -f + /proc/<pid>/mem)"]
        GhostC2["Ghost C2 Mirage Engine (SLIRP guestfwd via socat, DNS Sinkhole & TLS Responders)"]
        Unhollower["PE Memory Un-Hollower (Section Realignment & Checksum Recalculation)"]
        RatEngine["RAT Config Buster (Static & In-Memory Decoders for Top 10 Families)"]
        HoneyVault["Honey-Vault Engine (Canary Credential Access Inspector)"]
        EvasionRadar["Evasion Radar (Timing, PEB, Mouse, ACPI/PCI Countermeasure Tracking)"]
        Suricata["Embedded Suricata IDS (Emerging Threats Stream Rules, <0.1ms/flow)"]
        ThreatDB["ThreatVault SQLite Storage & Dynamic EDL Firewall Feed (/intel/blocklist.txt)"]
        Packager["Forensic Case Packager (.openware & Splunk/Sentinel/Cortex SOAR Dispatch)"]
    end

    subgraph Guest["Sandboxed Guest Virtual Machine (linux_alpine 512M / linux_ubuntu 1024M / windows_10 4096M q35)"]
        Kernel["QEMU Micro-VM (/dev/vda COW Overlay, 9p Unmount & Workstation Cloaking)"]
        Sysmon["In-Guest Monitor Agent (strace -f / Inotify / Sysmon / /proc/<pid>/mem Dumper)"]
        Canaries["Honey-Vault Decoys (.aws/credentials, Chrome Login Data, KeePass, Wallets)"]
        TargetPayload["Detonated Binary (.exe, .elf, .sh, .py, .apk) OR URL (Chromium / surf)"]
    end

    UI <-->|"Sub-50ms RFB WebSocket (:6080)"| Kernel
    UI <-->|"Direct Loopback RDP (:33890) / SSH (:2200)"| Kernel
    Sysmon -->|"VirtIO Serial Tap (Zero Network Footprint)"| VirtioTap
    VirtioTap --> HoneyVault
    VirtioTap --> EvasionRadar
    VirtioTap --> RatEngine
    VirtioTap --> Gateway
    TargetPayload -->|"DNS & HTTP/HTTPS Traffic"| GhostC2
    GhostC2 --> Suricata
    Suricata --> Gateway
    Controller -->|"400ms QMP savevm / loadvm"| Kernel
    Unhollower --> Packager
    ThreatDB --> Gateway
```

---

## 🎛️ Enterprise SOC Analyst Capabilities

### 1. The Flexible Analyst Cockpit & Layout Engine
* **4 Operational Layout Modes**:
  * `[ ⊞ Split 55/45 ]`: Simultaneous interactive execution and real-time behavioral telemetry.
  * `[ 🖥️ Max VM (100%) ]`: Dedicated high-resolution desktop view for hands-on human-in-the-loop triage.
  * `[ 📊 Max Data (100%) ]`: Full-width display for complex causality DAGs, decrypted network streams, and reverse engineering.
  * `[ 🪟 Pop-Out Dual Screen ]`: Detaches the VM into an independent browser window synchronized via `BroadcastChannel` ($<5\text{ms}$ IPC latency) across multi-monitor setups.
* **Interactive X11 Console & Detonation Streaming**: `Screen (noVNC)` connects via an authenticated WebSocket RFB proxy (`/api/v1/sessions/{id}/vnc`) with `ResizeObserver` Fit / 1:1 scaling and symbol-aware clipboard paste into Openbox `:0` consoles. Active detonations mirror live output into both the VirtIO Guest Terminal and an on-screen `Live Detonation Log` `xterm` window (while keeping GUI browser windows visible on URL detonations).
* **Compact Telemetry Sub-Views**: Streamlined 6-column tables for `HTTP Requests`, `Connections` (with JA3/SNI), `DNS Requests`, `Network Threats`, and 5-column `Files` plus word-wrapped `Debug` stream prevent horizontal clipping inside split viewports (`1440x900`).

### 2. Direct Guest Access Bridges (Loopback RDP & SSH)
* **Windows Native RDP Bridge**: Port 3389 forwarded to host loopback `127.0.0.1:{rdp_port}` (default `33890`). Provides a 1-click `[ 🖥️ Download .RDP Profile ]` action for native 60 FPS remote desktop via `mstsc.exe` or Remmina.
* **Linux Shell SSH Bridge**: Port 22 forwarded to host loopback `127.0.0.1:{ssh_port}` (default `2200`) with 1-click `[ 🔑 Copy SSH Command ]`.

### 3. "Ghost C2 / Mirage Engine" (Autonomous C2 Responder & HTTPS MITM)
* **Dead Malware Resurrection**: Resurrects dormant malware whose external C2 infrastructure is offline, dead, or returning `NXDOMAIN`.
* **Dynamic CA Trust & DNS Sinkhole**: Syncs only the public `MalVim Root CA` cert into Linux guests (`update-ca-certificates` + Chromium SPKI pinning) alongside a per-session TCP/UDP `DnsSink` (`198.51.100.2` via SLIRP `guestfwd` + guest `UdpToTcpDnsRelay`), decrypting TLS in `HttpsMitmProxy` and correlating `capture.pcap` JA3 hashes onto live HTTPS flows.
* **Dynamic Sinkhole Routing**: 1-click domain and IP sinkholing that reroutes guest traffic into synthetic HTTP 200/TLS responders.
* **Interactive Mock C2 Responder**: Slide-out drawer to craft custom text, JSON, or base64 C2 command responses injected straight into active guest TCP sockets.

### 4. PE Memory Un-Hollower ("Carve-to-EXE")
* **Ghidra-Ready Binaries**: Memory-injected or process-hollowed binaries extracted from RAM dumps cannot run in Ghidra due to virtual-vs-raw section misalignment.
* **Header Alignment & Checksum Repair**: Parses PE/DOS headers, maps virtual memory addresses back to physical file offsets (`PointerToRawData`), recalculates section alignments, repairs Import Tables (IAT), and fixes PE checksums.
* **1-Click Export**: Yields a 100% valid, runnable, uncorrupted `.exe` binary ready for immediate disassembly.

### 5. Automated RAT & Stealer Configuration Buster
* **Top Malware Families**: Statically and dynamically parses configurations for *AsyncRAT*, *AgentTesla*, *Remcos*, *Lumma*, *RedLine*, *Cobalt Strike*, and *Mirai*.
* **Extracted Artifacts**: Dissects C2 IPs, domain hostnames, ports, encryption keys (AES/RC4), initialization vectors, salts, mutexes, install names, campaign IDs, and version strings.
* **Pinned RAT Card**: Glowing `#rat-config-card` pinned above the Process Tree with 1-click JSON export and auto-defanged indicator copying.

### 6. "Honey-Vault" (Canary Credential & Decoy Trap)
* **Pre-Seeded Corporate Decoys**: Automatically seeds guest sandboxes with realistic secrets:
  * AWS Production Keys (`AppData\Roaming\.aws\credentials` & `~/.aws/credentials`)
  * Chrome Saved Passwords (`Chrome\User Data\Default\Login Data`)
  * KeePass Master Database (`passwords.kdbx` & `vault.kdbx`)
  * Bitcoin Core Key (`Bitcoin\wallet.dat`)
  * OpenSSH Root Keys (`~/.ssh/id_rsa` & `~/.ssh/id_ed25519`)
* **Zero False-Positive Guarantee**: Ignores whitelisted system processes (`explorer.exe`, `svchost.exe`, `dwm.exe`, `systemd`) while immediately triggering on any unauthorized non-system process.
* **Instant Malicious Assertion**: Tripping a canary secret tags telemetry with `honey_vault:breached`, sets the verdict to **100/100 MALICIOUS**, and pins glowing crimson alert `#honey-vault-alert` above the Process Tree.

### 7. Anti-Analysis Evasion Radar
* **Live Evasion Scorecard**: Detects malware's anti-analysis tricks in real time:
  * Timing Delays (`Sleep > 60s`, `NtDelayExecution`) $\rightarrow$ *Thwarted by Hypervisor Time-Warp & Fast-Forward Engine*
  * Debugger / PEB Checks (`BeingDebugged`, `IsDebuggerPresent`, `ProcessDebugPort`) $\rightarrow$ *Thwarted (Zero Spoofed in PEB)*
  * Human Interaction / Mouse Checks (`GetCursorPos`, `GetLastInputInfo`) $\rightarrow$ *Thwarted by Autonomous Synthetic Mouse Jitter*
  * Hypervisor Registry & DMI Scans (`QEMU`, `VBOX`, `VMware`) $\rightarrow$ *Thwarted by Dell OptiPlex Hardware Masquerade & Sanitized ACPI/PCI IDs*
  * RDTSC Cycle Differential Checks $\rightarrow$ *Thwarted by Constant TSC Scaling & Paravirtual KVM Clock*
* **In-Topbar Pill**: `[ 🛡️ Evasion Radar: N Thwarted ]` (`#btn-evasion-radar`) opening the countermeasure scorecard modal `#evasion-radar-modal`.

### 8. 400ms COW Micro-Checkpoints (Time-Travel Branching)
* **Microsecond Snapshots**: Live memory and disk snapshots via QMP `savevm` and `loadvm`.
* **Instant What-If Testing**: VNC toolbar buttons `[ 📸 Snapshot ]` (`#btn-create-checkpoint`) and `[ ⏪ Revert (400ms) ]` (`#btn-revert-checkpoint`) allow analysts to branch execution, test different user choices (e.g. clicking "Cancel" vs "Allow"), and rewind the guest VM in $<500\text{ms}$ without a 30s reboot.

### 9. Global Threat Intel Hub (`/intel`) & Firewall Blocklist Export
* **Persistent IOC Intelligence**: SQLite `ThreatVault` indexes all historical and in-flight IOCs with full-text search across IPs, domains, hashes, and malware families.
* **Palo Alto / Fortinet / pfSense Blocklist Feed**: `GET /api/v1/intel/blocklist.txt` serves a valid plain-text External Dynamic List (EDL) feed containing deduplicated, refanged malicious C2 IPs and domain hostnames with EDL comment headers.
* **Dedicated Intel Dashboard**: Full-screen view at `/intel` featuring distribution charts, C2 infrastructure tables, and 1-click blocklist downloads.

### 10. Offline GCHQ CyberChef Studio (v11.6.0)
* **350+ Cryptographic Operations**: Complete client-side GCHQ CyberChef integrated with zero internet dependencies.
* **Deep Workspace Integration**: Access via full-page view `/tools/cyberchef` or slide-out Cockpit drawer (`CyberChefDrawer.tsx`) with 1-click data forwarding from HTTP streams, memory dumps, and base64 payloads.

### 11. Grounded Workbench Settings (`/settings`) & Pure OLED Black
* **Pure OLED `#000000` Black Theme**: Designed for dark SOC environments with crisp cyan and emerald accents.
* **Detonation Profiles**: Configure default timeouts (`60s`, `120s`, `300s`, `600s`, `900s`, and `0 = Manual Stop`).
* **Storage Housekeeping**: View SQLite database disk consumption and run dry-run safe database purges (`#modal-clear-history`).

### 12. Forensic Packaging & Outbound SIEM/SOAR Dispatch
* **Signed Case Bundles (`.openware`)**: Export complete verifiable forensic cases containing full SQLite telemetry, PCAP captures, memory dumps, carved PEs, and a cryptographic SHA256 integrity manifest.
* **Outbound SIEM/SOAR Dispatchers**: Native connectors dispatch normalized OCSF/ECS events to Splunk HEC, Elastic/OpenSearch, Microsoft Sentinel, Cortex XSOAR, TheHive, Wazuh, and custom webhooks.
* **1-Click SOC Ticket Generator**: `#btn-copy-soc-ticket` generates ready-to-paste markdown tickets for Jira/ServiceNow with automatically defanged indicators (`hxxps://`, `198.51.100[.]45`).

---

## 🗺️ Viewport & Operational Navigation Matrix (11 Dedicated Workspaces)

MalVim provides 11 dedicated, production-hardened workspaces engineered for the enterprise SOC triage lifecycle:

| # | Workspace View | Route | Primary Operational Capabilities |
| :-: | :--- | :--- | :--- |
| **1** | **Welcome / Triage Dashboard** | `/` or `/welcome` | Pre-flight rapid static triage, instant drag-and-drop sample dropzone, URL submission, auto-extract archive triage (`.zip`/`.7z`), one-click detonation presets, and live hypervisor/cluster health metrics. |
| **2** | **Threat Vault & Archive** | `/vault` | Persistent SQLite repository indexing all historical detonations, forensic artifacts, PCAP captures, memory dumps, batch operations, tag-based filtering, and dry-run safe database pruning. |
| **3** | **Interactive Sandbox Cockpit** | `/sandbox` | Dual-deck analyst workbench with sub-50ms RFB canvas, 400ms COW checkpoint branching, real-time VirtIO telemetry tap, interactive Ghost C2 mock responder drawer, Honey-Vault decoy alerts, and PE memory un-hollowing. |
| **4** | **Executive Forensic Report** | `/report` | Technical and executive incident reports, interactive MITRE ATT&CK matrix drill-down, multi-format SOC ticket generator (Markdown, Jira, ServiceNow), white-paper print/PDF styling, and STIX 2.1 JSON export. |
| **5** | **Differential Detonation Matrix** | `/differential` | Side-by-side comparative behavioral analysis of two samples or runs (e.g. packed vs unpacked, differing OS profiles), highlighting operational deltas across processes, network sockets, registry keys, and file modifications. |
| **6** | **Global Threat Intel Hub** | `/intel` | Persistent IOC intelligence search, live firewall External Dynamic List (EDL) feed for Palo Alto / Fortinet / pfSense (`/api/v1/intel/blocklist.txt`), malware family trackers, and one-click pivots to VirusTotal, AbuseIPDB, Shodan, and AlienVault OTX. |
| **7** | **Offline CyberChef Studio** | `/cyberchef` | Fully vendored client-side GCHQ CyberChef (350+ cryptographic, decompression, and encoding recipes) with one-click forensic pipeline recipes and slide-out Cockpit drawer integration. |
| **8** | **Retrospective Threat Hunter** | `/retro-hunt` | Offline retrospective YARA and IOC pattern matching across all historical vault samples, PCAPs, and memory dumps with syntax-validated query templates, snippet previews, and scan history drawer. |
| **9** | **Purple Team Benchmark** | `/purple-team` | Automated adversarial emulation and defense validation, mapping observed guest behaviors to ATT&CK techniques, scoring defense coverage, and highlighting telemetry detection gaps. |
| **10** | **Cluster Orchestration** | `/cluster` | Multi-node hypervisor cluster management, worker node status monitoring, priority-based distributed job queue scheduling, automated worker harvesting, and cluster API key generation. |
| **11** | **Platform Settings & Diagnostics** | `/settings` | Hypervisor configuration, timeout profiles, SIEM/SOAR webhook configuration with SSRF scheme validation, storage footprint metrics, and audit logs. |

---

### Guest OS Profiles, Tracing & Cloaking
* **`linux_alpine`** (`512` MB RAM default): X11 + Openbox + Chromium GUI desktop with live `strace -f` syscall tracing on detonations and dropped payloads.
* **`linux_ubuntu`** (`1024` MB RAM default): `cloud-init` seed ISO (`cidata_ubuntu.iso`) + X11 + Openbox + non-snap WebKitGTK `surf` browser + `strace -f` syscall tracing.
* **`windows_10`** (`4096` MB enforced RAM, `-machine q35`): Offline air-gapped Windows guest profile with VirtIO serial harness.
* **In-Flight Memory & Stealth**: Real `/proc/<pid>/mem` VirtIO memory dumps feed RWX carving and hex inspection, while Linux guests unmount bootstrap `9p` shares post-launch and populate realistic workstation artifacts (`~/.config/chromium`, `~/Documents`).

---

## ⚙️ Configuration & Environment Variables

MalVim enforces SOC RBAC authentication by default (`MALVIM_AUTH_ENABLED=true`):
* **Dual-Mode Credentials**: Authenticate via `X-API-Key` header or `Authorization: Bearer <jwt>` issued by `POST /api/v1/system/token` (which also sets a signed `HttpOnly` cookie `openware_access_token` scoped to `/api/v1`).
* **Auth-Safe Streaming & Exports**: Frontend downloads use authenticated `fetch()` Blob URLs. Raw `?api_key=` query parameters are rejected (`401`), while `?token=<jwt>` query auth is restricted strictly to read-only `GET` `/events`, `/screenshot`, and `/report.html` routes.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `OPENWARE_CORS_ORIGINS` | *(localhost / 127.0.0.1)* | Comma-separated list of permitted CORS origins (e.g. `http://localhost:5173,https://soc.corp.internal`). |
| `MALVIM_AUTH_ENABLED` | `true` | Enables strict `X-API-Key` / Bearer JWT / `HttpOnly` cookie enforcement across API routers. |
| `MALVIM_ADMIN_API_KEY` | *(override in env)* | Admin secret for vault/cluster administration and RBAC key management (`X-API-Key`). |
| `MALVIM_ANALYST_API_KEY` | *(override in env)* | Analyst secret for detonation, telemetry inspection, and Threat Intel exports (`X-API-Key`). |
| `MALVIM_JWT_SECRET` | *(override in env)* | HMAC secret used to sign JWT Bearer tokens and `AuditLogger` entries. |
| `MALVIM_TEST_AUTH_BYPASS` | `0` | When set to `"1"`, enables auth bypass for isolated local/CI test runs only. |
| `MALVIM_IMAGE_DIR` | `./guest/images` | Directory containing read-only (`0444`) golden `*.qcow2` base images. |
| `MALVIM_VAULT_DB_PATH` | `~/.malvim/vault.db` | Persistent SQLite Threat Vault database path. |
| `MALVIM_SESSIONS_DIR` | `/tmp/malvim/sessions` | Ephemeral per-session directory for qcow2 COW overlays, sockets, and PCAPs. |

---

## 💻 Headless CLI Detonator (`malvim-cli`)

For automated SOAR playbooks, SIEM webhook responders, and CI/CD binary verification pipelines:

```bash
# Headless Detonation with Complete Forensic Case Export
./scripts/malvim detonate samples/credential_stealer.sh \
    --os linux_alpine \
    --timeout 300 \
    --report ./report.html \
    --pcap ./traffic.pcap \
    --stix ./iocs.stix2.json \
    --json ./telemetry.json
```

### Static Triage
```bash
# Rapid Pre-Flight Triage (Hashes, File Format, YARA, Entropy, Extracted Strings)
./scripts/malvim info samples/crypto_miner.elf
```

---

## 🏁 Quickstart Guide

### System Prerequisites
* **Operating System**: Linux (Ubuntu 22.04+, Debian 12+, Arch Linux, Fedora)
* **Virtualization**: `/dev/kvm` accessible to your user (`sudo usermod -aG kvm $USER`)
* **Core Binaries**: `qemu-system-x86_64`, `qemu-img`, `socat` (required for SLIRP `guestfwd` all-IP C2 interception), plus `genisoimage` & `debugfs` (`e2fsprogs`) for guest image builds
* **Runtimes**: Python 3.12+, Node.js 20+

### Local Host Self-Diagnostic & Launch
Verify host readiness (`KVM`, `QEMU`, `socat`, `SQLite WAL`, ports):

```bash
PYTHONPATH=backend .venv/bin/python -m app.cli.doctor --json
```

Launch the FastAPI backend as a **single worker** (`SessionManager._sessions`, QMP sockets, and dynamic port allocations are in-process):

```bash
PYTHONPATH=backend .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

### 1-Command Development Setup
Clone the repository and launch both the FastAPI backend and React frontend concurrently:

```bash
git clone https://github.com/malvim-project/malvim.git
cd malvim

# Launches backend (port 8000) and frontend (port 5173) with live reload
./scripts/dev.sh
```

Navigate to `http://localhost:5173` to access the MalVim Analyst Cockpit.

---

## 🧪 Comprehensive Verification Suite

MalVim enforces strict test-driven development, continuous integration, and zero-regression testing:

```bash
# 1. Run complete backend test suite
PYTHONPATH=backend .venv/bin/pytest backend/tests/ -q

# 2. Run host diagnostic self-check
PYTHONPATH=backend .venv/bin/python -m app.cli.doctor --json

# 3. Run production frontend TypeScript & Vite build
npm --prefix frontend run build

# 4. Run appliance deployment validation check
./scripts/setup_appliance.sh --check-only
```

---

## 🛡️ Clean-Room MIT License

MalVim is licensed under the permissive **MIT License**. It is developed clean-room from the ground up: strictly zero GPL code copied from legacy sandboxes.

```
Copyright (c) 2026 MalVim Project Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions...
```
