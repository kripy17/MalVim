# MalVim (OpenWare) Architecture Specification

**MalVim** is an offline-first, interactive, open-source dynamic malware analysis workbench. Designed for high-velocity incident response and threat intelligence teams, MalVim combines the responsive user experience of ANY.RUN with the privacy and control of an air-gapped, rootless Linux KVM hypervisor.

Analysts can execute suspicious binaries and malicious URLs inside disposable virtual machines, interact live with the guest desktop in their browser, resurrect dead malware with the autonomous Ghost C2 Mirage Engine, un-hollow memory into valid runnable EXEs, spring zero-false-positive Honey-Vault canary traps, branch execution via 400ms COW micro-checkpoints, and export Palo Alto / Fortinet / pfSense firewall blocklists directly to their SOC.

---

## 1. System Topology & Architecture Blueprint

```mermaid
flowchart TD
    subgraph UI["Analyst Cockpit (React 19 + TypeScript + Tailwind CSS)"]
        Layout["Layout Switcher: Split 55/45 | Max VM 100% | Max Data 100% | Pop-Out Dual Screen"]
        VNC["VNC Deck: Sub-50ms RFB Canvas, 400ms COW Checkpoints, Direct RDP & SSH Bridges"]
        Causality["Causality Deck: Process DAG, Honey-Vault Alert, RAT Config Card, HTTP Stream Inspector"]
        Chef["GCHQ CyberChef Studio (350+ Cryptographic Operations Vendored Client-Side)"]
        IntelView["Threat Intel Hub: IOC Cross-Search, EDL Blocklist Feed Preview, C2 Port Analytics"]
    end

    subgraph Host["Host Hypervisor Platform (Single-Worker FastAPI + Python 3.12 + Linux Userspace KVM)"]
        Gateway["REST & SSE API Gateway (/api/v1/sessions, /api/v1/intel, /api/v1/vault · RBAC)"]
        Controller["Hypervisor Controller (QMP savevm/loadvm, COW qcow2 Storage Engine)"]
        Virtio["VirtIO Serial Demuxer (UNIX Domain Socket Telemetry + strace -f + /proc/<pid>/mem)"]
        GhostC2["Ghost C2 Mirage Engine (SLIRP guestfwd via socat, DNS Sinkhole & TLS Responders)"]
        Unhollower["PE Memory Un-Hollower (Section Realignment & Checksum Recalculation)"]
        RatEngine["RAT Config Extractor (Static & In-Memory Regex Decoders for Top 10 Families)"]
        HoneyVault["Honey-Vault Engine (Canary Credential Access Inspector & Zero FP Alerting)"]
        EvasionRadar["Evasion Radar (Sleep Warp, PEB Spoofing, Mouse Jitter, ACPI/PCI Sanitizer)"]
        Suricata["Embedded Suricata IDS (Emerging Threats Stream Rules, <0.1ms per flow)"]
        ThreatDB["ThreatVault SQLite Engine (vault.db & Dynamic EDL Firewall Feed Generator)"]
        Packager["Forensic Case Packager (.openware & Splunk/Sentinel/Cortex SOAR Dispatch)"]
    end

    subgraph Guest["Sandboxed Guest VM (linux_alpine 512M / linux_ubuntu 1024M / windows_10 4096M q35)"]
        Kernel["QEMU Micro-VM (/dev/vda COW Overlay, 9p Unmount & Workstation Cloaking)"]
        Sysmon["In-Guest Monitor Agent (strace -f / Inotify / Sysmon / /proc/<pid>/mem Dumper)"]
        Canaries["Honey-Vault Decoys (.aws/credentials, Chrome Login Data, KeePass, Wallets)"]
        TargetPayload["Detonated Binary (.exe, .elf, .sh, .py, .apk) OR URL (Chromium / surf)"]
    end

    UI <-->|"Sub-50ms RFB WebSocket (:6080)"| Kernel
    UI <-->|"Direct Loopback RDP (:33890) / SSH (:2200)"| Kernel
    Sysmon -->|"VirtIO Serial Port (/dev/virtio-ports/malvim.agent)"| Virtio
    Virtio --> HoneyVault
    Virtio --> EvasionRadar
    Virtio --> RatEngine
    Virtio --> Gateway
    TargetPayload -->|"DNS & HTTP/HTTPS Traffic"| GhostC2
    GhostC2 --> Suricata
    Suricata --> Gateway
    Controller -->|"400ms QMP savevm / loadvm"| Kernel
    Unhollower --> Packager
    ThreatDB --> Gateway
```

---

## 2. The 12 Architectural Pillars & Subsystem Deep Dives

### Pillar 1: Sub-50ms RFB Canvas & Multi-Monitor Layout Engine
* **Remote Framebuffer (RFB) Engine**: Connects via an authenticated backend WebSocket RFB proxy (`/api/v1/sessions/{id}/vnc`) to QEMU's internal VNC server with `ResizeObserver` dynamic Fit / 1:1 viewport scaling, hardware cursor tracking, and symbol-aware clipboard paste.
* **4 Flexible Layout Modes**:
  * `[ ⊞ Split 55/45 ]`: Side-by-side view balancing desktop execution with live process causality and compact 6-column telemetry tables (`HTTP Requests`, `Connections`, `DNS Requests`, `Network Threats`, 5-column `Files`, wrapped `Debug` stream).
  * `[ 🖥️ Max VM (100%) ]`: Maximizes the VM display to 100% width and height for hands-on interactive malware interaction.
  * `[ 📊 Max Data (100%) ]`: Expands telemetry, memory forensics, decrypted HTTP inspector, and disassembly views to 100% width.
  * `[ 🪟 Pop-Out Dual Screen ]`: Detaches the VM into an independent pop-out window using the HTML5 `BroadcastChannel` API (`<5ms` sync latency) across dual-monitor and triple-monitor SOC stations.
* **X11 Console & Detonation Streaming**: Openbox desktop sessions render on `:0` (Alpine `vt1`, Ubuntu `vt7`). Detonation output streams over VirtIO into the interactive Guest Shell and mirrors into an on-screen `Live Detonation Log` `xterm` window (bypassed cleanly during GUI URL browser launches). Analysts can pin timestamp/keyframe-anchored notes directly inside the Cockpit (synced across `notes.json`, ThreatVault `full_bundle`, and exported `.openware` bundles), while ATT&CK views report an honest `0`-hit empty state whenever no techniques are observed.

### Pillar 2: Copy-on-Write (COW) Hypervisor Manager & 400ms Micro-Checkpoints
* **Rootless Userspace Operation**: QEMU runs completely in unprivileged userspace using direct KVM hardware acceleration (`/dev/kvm`) alongside host `socat` for SLIRP `guestfwd` transparent all-IP C2 interception. The FastAPI gateway runs as a **single Uvicorn worker** (`--workers 1`) because `SessionManager._sessions`, QMP control sockets, and dynamic port allocations are managed in-process.
* **Guest OS Profiles**:
  * `linux_alpine` (`512` MB RAM default): X11 + Openbox + Chromium GUI desktop with `strace -f` / `tracerless` telemetry.
  * `linux_ubuntu` (`1024` MB RAM default): `cloud-init` seed ISO (`cidata_ubuntu.iso`) + X11 + Openbox + WebKitGTK `surf` browser + `strace -f` / `tracerless` telemetry.
  * `linux_arm` / `linux_arm64` / `linux_mips` / `linux_mipsel` / `linux_x86`: Cross-architecture Linux ELF execution under `qemu-user` (`arm`, `aarch64`, `mips`, `mipsel`, `i386`) paired with `TelnetTrapServer` (`:23`/`:2323`) and `MiraiCncServer` (`:48101`).
  * `windows_10` (`4096` MB enforced RAM, `-machine q35`): Offline Windows guest image.
* **Cluster Pool & Honest Diagnostics**: `PreWarmedPoolManager` reconciles directly with active `SessionManager` leases and measured warmup timings, `ClusterTaskWorker` dispatches priority-queued jobs through `SessionManager`, Purple Team benchmarks validate synthesized YARA (`yara-python`) and Sigma rules against real benign-corpus baselines, and `memory/diff` operates strictly inside path-contained session dump directories (`T1 <-> T2`).
* **Instant Ephemeral Overlays**: Golden base OS images (`base_linux.qcow2`, `base_ubuntu.qcow2`, `base_win10.qcow2`) are strictly read-only (`chmod 0444`). Every detonation spawns an ephemeral qcow2 COW overlay:
  ```bash
  qemu-img create -f qcow2 -b /images/base_linux.qcow2 -F qcow2 /tmp/sessions/{id}/overlay.qcow2
  ```
* **400ms COW Micro-Checkpoints**: Live memory and disk state snapshots created via QMP commands `human-monitor-command savevm {tag}` and restored via `human-monitor-command loadvm {tag}`. Enables non-destructive "what-if" time-travel branching (testing "Allow" vs "Cancel" user choices) in $<500\text{ms}$ without a 30s VM reboot.

### Pillar 3: Out-of-Band VirtIO Telemetry Tap
* **Zero TCP/IP Dependency**: In-guest telemetry avoids virtual network stacks entirely. Malware with kernel or root privileges that disables network adapters, poisons DNS, or blocks local ports cannot silence the out-of-band VirtIO serial port (`/dev/virtio-ports/malvim.agent` on Linux, `\\.\Global\malvim.agent` on Windows).
* **Line-Delimited JSON Demuxer & Syscall/Memory Capture**: Host listens on an isolated UNIX domain socket (`/tmp/sessions/{id}/agent.sock`), streaming structured telemetry events (`process`, `file`, `network`, `syscall`, `rwx_memory`) enriched by in-guest `strace -f` detonation tracing and real `/proc/<pid>/mem` VirtIO memory dumps.
* **Stealth Cloaking**: Following guest bootstrap, the Linux agent unmounts `9p` host-share mounts and seeds realistic workstation artifacts (`~/.config/chromium`, `~/Documents`) before payload execution.

### Pillar 4: Direct Guest Access Bridges (Loopback RDP & SSH)
* **Windows Native RDP Bridge**: Guest port 3389 forwarded to host loopback `127.0.0.1:{rdp_port}` (default 33890). Provides a 1-click `[ 🖥️ Download .RDP Profile ]` action for native 60 FPS remote desktop control via `mstsc.exe` or Remmina.
* **Linux Shell SSH Bridge**: Guest port 22 forwarded to host loopback `127.0.0.1:{ssh_port}` (default 2200) with 1-click `[ 🔑 Copy SSH Command ]` for direct CLI terminal interaction.

### Pillar 5: "Ghost C2 / Mirage Engine" (Autonomous C2 Responder)
* **Dead Malware Resurrection**: When malicious samples connect to decommissioned, sinkholed, or offline C2 infrastructure, execution stalls. The Mirage Engine intercepts DNS (via per-session TCP+UDP `DnsSink` + guest `UdpToTcpDnsRelay`) and TCP/TLS handshakes (`HttpsMitmProxy` with live CA leaf+chain minting and `capture.pcap` JA3 correlation), synthesizing valid HTTP 200/TLS responses without guest CA trust errors.
* **Selective Sinkhole Routing**: Allows analysts to selectively sinkhole or release specific destination domains and IPs via `POST /api/v1/sessions/{id}/c2/sinkhole`.
* **Interactive Socket Injection**: Analysts can craft custom JSON, text, or binary C2 tasking packets in the Mock C2 drawer and dispatch them directly into live in-flight guest sockets.

### Pillar 6: In-Flight PE Memory Un-Hollower ("Carve-to-EXE")
* **The Process Hollowing Bottleneck**: Injected or hollowed PE payloads dumped directly from RAM cannot be analyzed in Ghidra or IDA Pro because virtual section addresses (`VirtualAddress`) do not match raw physical file alignments (`PointerToRawData`).
* **Header Parsing & Alignment Repair** ([`backend/app/forensics/pe_unhollower.py`](../backend/app/forensics/pe_unhollower.py)):
  * Parses DOS header (`e_lfanew`) and NT Optional Headers (PE32 / PE32+).
  * Iterates section headers: maps memory buffers at `VirtualAddress` to target offsets at `PointerToRawData`.
  * Recalculates section alignments, fixes Import Address Tables (IAT), and recalculates standard PE checksums.
  * Emits 100% valid, runnable, uncorrupted `.exe` binaries ready for decompilation.

### Pillar 7: Automated RAT & Stealer Configuration Buster
* **Signature & Heuristic Extraction** ([`backend/app/analysis/rat_config.py`](../backend/app/analysis/rat_config.py)):
  * Automatically inspects static buffers and memory strings for top malware families: *AsyncRAT*, *AgentTesla*, *Remcos*, *Lumma*, *RedLine*, *Cobalt Strike*, and *Mirai*.
  * Extracts C2 IP addresses, domain hostnames, port arrays, AES/RC4 encryption keys, initialization vectors, salts, mutexes, install names, campaign IDs, and version strings.
  * Pinned glowing card `#rat-config-card` above the Process Tree with 1-click JSON export and auto-defanged indicator copying.

### Pillar 8: "Honey-Vault" (Canary Credential & Decoy Trap)
* **Pre-Seeded Canary Secrets** ([`backend/app/analysis/honey_vault.py`](../backend/app/analysis/honey_vault.py)):
  * Guest sandboxes are pre-loaded with realistic decoy credentials across cloud, browser, password manager, and crypto domains.
  * Monitored canary paths:
    * AWS IAM Keys: `AppData\Roaming\.aws\credentials` & `~/.aws/credentials` (`T1552.001`)
    * Chrome Saved Passwords: `AppData\Local\Google\Chrome\User Data\Default\Login Data` (`T1555.003`)
    * KeePass Database: `passwords.kdbx` & `vault.kdbx` (`T1555.005`)
    * Bitcoin Wallet: `Bitcoin\wallet.dat` (`T1005`)
    * OpenSSH Root Keys: `~/.ssh/id_rsa` & `~/.ssh/id_ed25519` (`T1552.004`)
* **Zero False-Positive Engine**: System whitelist ignores core OS processes (`explorer.exe`, `svchost.exe`, `dwm.exe`, `systemd`) while immediately triggering on any unauthorized non-system process.
* **Instant 100/100 Malicious Assertion**: Canary breaches immediately tag events with `honey_vault:breached`, set session verdict to **100/100 MALICIOUS**, and display the glowing `#honey-vault-alert` banner.

### Pillar 9: Anti-Analysis Evasion Radar
* **Real-Time Evasion Detection** ([`backend/app/analysis/evasion_radar.py`](../backend/app/analysis/evasion_radar.py)):
  * Real-time scorecard detecting malware's anti-analysis tricks:
    * Extended Sleep Delays $\rightarrow$ Neutralized by Hypervisor Time-Warp & Fast-Forward
    * Debugger / PEB Checks $\rightarrow$ Neutralized by Zero-Spoofed PEB
    * Mouse / Human Interaction Polling $\rightarrow$ Neutralized by Autonomous Synthetic Mouse Jitter
    * Hypervisor Registry / DMI Scans $\rightarrow$ Neutralized by Dell OptiPlex Hardware Masquerade & Sanitized ACPI/PCI IDs
    * RDTSC CPU Cycle Delta Inspection $\rightarrow$ Neutralized by Constant TSC Scaling & Paravirtual KVM Clock
* **Topbar Pill & Scorecard**: In-topbar pill `[ 🛡️ Evasion Radar: N Thwarted ]` (`#btn-evasion-radar`) opening modal `#evasion-radar-modal` with green checkmarks confirming hypervisor mitigations.

### Pillar 10: Persistent SQLite ThreatVault & Firewall Blocklist Feed (`/intel`)
* **Thread-Safe SQLite Engine** ([`backend/app/db/vault.py`](../backend/app/db/vault.py)):
  * Stores session metadata, similarity hashes (imphash, ssdeep, attack sequence hashes), and indexed IOCs in `vault.db`.
* **Palo Alto / Fortinet / pfSense EDL Feed** ([`backend/app/api/intel.py`](../backend/app/api/intel.py)):
  * `GET /api/v1/intel/blocklist.txt` serves an External Dynamic List (EDL) in plain text (`text/plain; charset=utf-8`).
  * Deduplicates refanged malicious C2 IPs and domain hostnames, filters RFC1918 private IP ranges, and formats output with standard firewall comment headers.
* **Threat Intel Hub** ([`frontend/src/views/ThreatIntelView.tsx`](../frontend/src/views/ThreatIntelView.tsx)): Dedicated `/intel` view with live search, distribution charts, and 1-click blocklist downloads.

### Pillar 11: Official GCHQ CyberChef Studio (v11.6.0)
* **350+ Cryptographic Operations**: Complete client-side GCHQ CyberChef integrated with zero internet dependencies.
* **Slide-Out Cockpit Drawer**: Access via dedicated route `/tools/cyberchef` or slide-out drawer (`CyberChefDrawer.tsx`) with 1-click data forwarding from decrypted HTTP streams, memory dumps, and base64 payloads.

### Pillar 12: Cryptographic Forensic Packaging (`.openware`), Cache-Fresh PDFs & SIEM/SOAR Dispatch
* **Hardened Signed Case Bundles** ([`backend/app/reporting/case_bundle.py`](../backend/app/reporting/case_bundle.py)):
  * Packages full SQLite telemetry, PCAP captures, `notes.json`, memory dumps, carved PEs, and a canonical SHA-256 + HMAC integrity manifest into verifiable `.openware` archives.
  * `verify_case_bundle()` and `import_case_bundle()` reject symlinks, hardlinks, non-regular tar members, traversal names, unsafe `session_id`s, and gzip decompression overruns (`MAX_BUNDLE_UNCOMPRESSED_BYTES = 256 MiB`) while re-hydrating `notes` and `events` cleanly into ThreatVault.
* **Unified Exports & Cache-Fresh Executive PDFs** ([`backend/app/reporting/ioc_normalizer.py`](../backend/app/reporting/ioc_normalizer.py), [`backend/app/reporting/pdf_generator.py`](../backend/app/reporting/pdf_generator.py)):
  * STIX 2.1, MISP 2.4, and OpenIOC 1.1 exporters share normalized IOC, network sink, JA3, and dropped-artifact extraction; Executive PDFs render Honey-Vault breaches, Ransomware alerts, and Vault-hydrated analyst notes with automatic `.report.pdf.sha256` + mtime cache invalidation.
* **SSRF-Protected Outbound SIEM/SOAR Normalization**:
  * Formats telemetry into OCSF and ECS JSON/NDJSON and dispatches to Splunk HEC, Elastic/OpenSearch, Microsoft Sentinel, Cortex XSOAR, TheHive, Wazuh, and Vault webhooks through `_validate_url()` (`follow_redirects=False`, private targets blocked unless `MALVIM_ALLOW_PRIVATE_SIEM_TARGETS=1`, hostname-only audit logging).
* **1-Click Defanged SOC Ticket Generator**: `#btn-copy-soc-ticket` formats complete incident response tickets for Jira/ServiceNow with defanged indicators (`hxxps://`, `[.]`).

---

## 3. Telemetry & Data Flow Pipeline

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as SOC Analyst
    participant UI as Analyst Cockpit (React 19)
    participant API as FastAPI Gateway
    participant KVM as QEMU/KVM Hypervisor
    participant Serial as VirtIO Serial Socket
    participant Honey as Honey-Vault Engine
    participant Radar as Evasion Radar
    participant Vault as ThreatVault (vault.db)

    Analyst->>UI: Upload Malware Sample (.exe, .elf, .sh)
    UI->>API: POST /api/v1/sessions/detonate
    API->>KVM: Generate Ephemeral COW Overlay & Boot Micro-VM
    KVM->>Serial: Attach /dev/virtio-ports/malvim.agent
    KVM->>UI: Stream Sub-50ms RFB Desktop Canvas (:6080)
    
    rect rgb(20, 30, 45)
        note over KVM,Honey: In-Guest Execution & Canary Trap Monitoring
        KVM->>Serial: Telemetry Event (Process, File, Registry, RWX)
        Serial->>Honey: Inspect File Access for Canary Decoys
        Honey-->>API: Breach Detected! Assert 100/100 Malicious
        Serial->>Radar: Inspect API calls (Sleep, PEB, RDTSC, Mouse)
        Radar-->>API: Evasion Thwarted! Log Hypervisor Mitigation
    end

    API->>UI: Real-Time SSE Stream (/api/v1/sessions/{id}/events)
    UI->>Analyst: Display #honey-vault-alert & Evasion Scorecard

    opt Time-Travel What-If Branching
        Analyst->>UI: Click [Snapshot]
        UI->>API: POST /sessions/{id}/checkpoint
        API->>KVM: QMP savevm snap_1 (384ms)
        Analyst->>UI: Test Risky Execution Path
        Analyst->>UI: Click [Revert (400ms)]
        UI->>API: POST /sessions/{id}/revert
        API->>KVM: QMP loadvm snap_1 (392ms)
    end

    Analyst->>UI: Click [Terminate]
    UI->>API: POST /sessions/{id}/terminate
    API->>Vault: Archive Telemetry & Update EDL Blocklist Feed
    API->>UI: Render Forensic Dossier & SIEM Dispatch
```

---

## 4. Session Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> Queued: Analyst uploads sample or submits URL
    Queued --> Initializing: Port allocation & session directory creation
    Initializing --> Spawning: Generate fast qcow2 COW overlay (<100ms)
    Spawning --> Running: QEMU boots with KVM, VirtIO serial & RFB canvas
    
    state Running {
        [*] --> Executing: Sample executed via VirtIO harness
        Executing --> Paused: Analyst clicks Pause (QMP stop)
        Paused --> Executing: Analyst clicks Resume (QMP cont)
        Executing --> Snapshotting: Analyst clicks Snapshot (QMP savevm)
        Snapshotting --> Executing: Snapshot committed (<400ms)
        Executing --> Reverting: Analyst clicks Revert (QMP loadvm)
        Reverting --> Executing: VM restored (<400ms)
        Executing --> Forking: Analyst clicks Branch Child Fork
        Forking --> Executing: Child COW overlay spawned
    }

    Running --> Extending: Analyst clicks [+120s]
    Running --> Terminating: Countdown timer expires OR analyst clicks Terminate
    Terminating --> PostProcessing: Flush PCAP, parse RAT configs, build .openware bundle
    PostProcessing --> Completed: COW overlay unlinked, IOCs indexed into vault.db
    Completed --> [*]
```

---

## 5. Security & Isolation Boundaries

1. **Rootless Userspace KVM & Single-Worker Orchestration**: The hypervisor orchestrator, virtual machine processes, and single-worker Uvicorn API gateway (`--workers 1`) execute as an unprivileged host user with zero setuid/root daemons.
2. **Enforced SOC Authentication, Upload Bounds & Credential Hygiene**: With `MALVIM_AUTH_ENABLED=true`, `/api/v1/sessions`, `/api/v1/intel`, `/api/v1/analysis`, `/api/v1/vault`, `/api/v1/cluster`, and `/metrics` (Prometheus `text/plain; version=0.0.4` gauges) require `X-API-Key`, `Authorization: Bearer <jwt>`, or signed `HttpOnly` cookie `openware_access_token` (minted by `POST /api/v1/system/token`). Unauthenticated `GET /health` (liveness) and `GET /ready` (`200` / `503` checking SQLite ThreatVault, writable `sessions_dir`, and `QEMU_BIN` without leaking secrets or host paths) support container orchestration. Browser downloads use authenticated `fetch()` Blob downloads, `?api_key=` query parameters are rejected (`401`), `?token=<jwt>` is restricted to read-only `GET` `/events`, `/screenshot`, and `/report.html`, uploads enforce `MALVIM_MAX_SAMPLE_UPLOAD_BYTES` (`413`) + filename sanitization, and artifact/session resolution enforces `validate_safe_session_id()` and `.is_relative_to()` containment.
3. **Virtual Network Isolation**: SLIRP `guestfwd` (`socat` TCP relay) + guest `iptables` NAT cleanly trap all outbound VM DNS/HTTP/HTTPS/raw-TCP egress into the host `DnsSink`, `HttpsMitmProxy`, Ghost C2 Mirage Engine, and Suricata IDS sinks with zero physical Internet routing.
4. **Out-of-Band VirtIO Separation**: Control commands, `strace -f` streams, and `/proc/<pid>/mem` memory dumps travel exclusively over dedicated VirtIO serial devices and host UNIX domain sockets.
5. **Zero-Leakage Guarantee**: Samples, memory dumps, decrypted C2 payloads, and telemetry never leave the analyst's local host or air-gapped network.

---

## 6. Clean-Room MIT Licensing Standard

MalVim is developed 100% clean-room under the permissive **MIT License**. It imports zero GPL code or proprietary artifacts from legacy sandboxes, ensuring complete freedom for commercial enterprise deployment, air-gapped defense networks, and open-source research.
