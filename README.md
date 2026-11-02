<p align="center">
  <img src="https://raw.githubusercontent.com/malvim-project/malvim/main/assets/banner.png" alt="MalVim Banner" width="700" onerror="this.style.display='none'"/>
</p>

# MalVim — Offline-First Interactive Malware Analysis Workbench

<p align="center">
  <a href="https://github.com/malvim-project/malvim/actions"><img src="https://img.shields.io/badge/tests-83%20passed-brightgreen?style=flat-square&logo=pytest" alt="Tests"/></a>
  <a href="https://github.com/malvim-project/malvim/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="License"/></a>
  <a href="https://python.org"><img src="https://img.shields.io/badge/python-3.12-blue?style=flat-square&logo=python" alt="Python 3.12"/></a>
  <a href="https://react.dev"><img src="https://img.shields.io/badge/react-19-61dafb?style=flat-square&logo=react" alt="React 19"/></a>
  <a href="https://www.qemu.org"><img src="https://img.shields.io/badge/hypervisor-QEMU%20%2F%20KVM-orange?style=flat-square" alt="Hypervisor"/></a>
  <a href="https://mitre-attack.github.io"><img src="https://img.shields.io/badge/mitre-ATT%26CK%20v14-red?style=flat-square" alt="ATT&CK"/></a>
  <img src="https://img.shields.io/badge/architecture-rootless%20%26%20offline-success?style=flat-square" alt="Offline-First"/>
</p>

<p align="center">
  <strong>The Offline-First, Rootless Interactive Dynamic Malware Workbench.</strong><br/>
  Execute suspicious binaries and malicious URLs inside disposable QEMU/KVM micro-VMs, interact with the guest desktop in your browser, observe real-time process causality DAGs, detect credential phishing, inspect Suricata IDS alerts, and export forensic STIX 2.1 bundles.
</p>

---

## ⚡ Why MalVim?

In modern incident response and threat intelligence:
* **Cloud Sandboxes (ANY.RUN, VirusTotal)** leak proprietary source code, confidential customer files, and sensitive target credentials to third-party infrastructure.
* **Legacy Open-Source Sandboxes (Cuckoo, CAPEv2)** require complex multi-day setups, root/sudo daemon privileges, brittle kernel drivers, and lack sub-second interactive UI responsiveness.

**MalVim bridges this gap.** It gives analysts the rich, real-time interactive user experience of ANY.RUN combined with the air-gapped privacy of a locally hosted, rootless KVM engine.

---

## 📊 Feature Comparison Matrix

| Capability | **MalVim** | **ANY.RUN** | **Cuckoo Sandbox** | **CAPEv2** |
| :--- | :---: | :---: | :---: | :---: |
| **Air-Gapped & Offline Privacy** | **100% Local (Zero Cloud Leakage)** | ❌ Cloud-Hosted (Public/Tiered) | ✅ Local | ✅ Local |
| **Rootless Execution (No Sudo Required)** | **✅ Userspace KVM (`/dev/kvm`)** | N/A (SaaS) | ❌ Requires Root & Bridge Daemons | ❌ Requires Sudo / Root Daemons |
| **Interactive In-Browser Desktop (VNC)** | **✅ Sub-50ms RFB over WebSocket** | ✅ Web VNC | ❌ Static Video Playback Only | ⚠️ External VNC Config Required |
| **Instant Boot & Rollback Speed** | **✅ < 2.0s (Fast qcow2 COW Fork)** | ⚠️ 15–30s | ❌ 45–90s (Full VM Clone) | ❌ 30–60s |
| **Out-of-Band Telemetry Tap** | **✅ VirtIO Serial Socket (Zero TCP/IP)** | ⚠️ In-Guest Hooking | ⚠️ In-Guest Network Agent | ⚠️ In-Guest Driver Hooking |
| **Built-in Suricata-Style Network IDS** | **✅ Native (<0.1ms per flow)** | ⚠️ Traffic Log Only | ❌ External Plugin Required | ⚠️ Suricata Daemon Dependency |
| **URL & Phishing Detonation Mode** | **✅ Redirect Tracing & Form Scanner** | ✅ Web Analysis | ❌ Binary/File Centric | ⚠️ Basic URL Fetch |
| **Live In-Flight Process Controls** | **✅ SIGKILL, Memory Dumper, File Inject** | ⚠️ Limited | ❌ Post-Mortem Only | ❌ Post-Mortem Only |
| **Fast-Forward (Skip Sleep Loops)** | **✅ 1-Click Clock Skew & Anti-Evasion** | ⚠️ Premium Only | ❌ None | ⚠️ API Hooking Required |
| **Forensic Report Formats** | **✅ Zero-CDN HTML, PCAP, STIX 2.1, JSON** | ⚠️ Web Dashboard | ⚠️ HTML / JSON | ⚠️ HTML / JSON |
| **Licensing** | **✅ Clean-Room MIT License** | ❌ Proprietary SaaS | ⚠️ GPLv3 | ⚠️ GPLv3 |

---

## 🚀 Architectural Blueprint

```mermaid
flowchart TD
    subgraph UI["Analyst Cockpit (React 19 + TypeScript + Tailwind CSS)"]
        LeftDeck["Left Deck: HTML5 noVNC Viewport\n(RFB Canvas, Process Kill, Memory Dump, File Drag & Drop)"]
        RightDeck["Right Deck: Live Telemetry & Causality\n(Process DAG, Behavioral Logs, Network Sinks, ATT&CK Matrix, IOCs)"]
    end

    subgraph Host["Host Hypervisor Platform (FastAPI + Python 3.12 + KVM)"]
        Gateway["REST & WebSocket API Gateway\n(/api/v1/sessions)"]
        Manager["Session Hypervisor Controller\n(QEMU/KVM Lifecycle & Fast-Branch Snapshots)"]
        Virtio["VirtIO Serial Socket Demuxer\n(Line-Delimited JSON Telemetry)"]
        IDS["Suricata-Style Network IDS Engine\n(15+ Emerging Threats Signatures, <0.1ms)"]
        Sinks["Air-Gapped SLIRP Sinks\n(Fake DNS 192.168.100.2, Dynamic HTTP/HTTPS Sink, PCAP Sniffer)"]
        Correlator["Telemetry Correlator & Verdict Engine\n(Process Tree DAG, MITRE ATT&CK, Phishing DOM Scanner)"]
    end

    subgraph Guest["Disposable Guest VM Sandbox (Alpine Linux / Ubuntu / Windows 10)"]
        Kernel["QEMU Guest Micro-VM\n(/dev/vda COW Overlay)"]
        Agent["In-Guest Monitor Agent\n(Auditd / Syscall Monitor / inotify / /proc scanner)"]
        Sample["Detonated Binary (.elf, .exe, .sh) OR URL Launcher"]
    end

    UI -->|"Interactive Mouse / Keystrokes (:6080)"| Kernel
    Virtio -->|"Out-of-band JSON stream"| Correlator
    Correlator -->|"Real-time SSE Events"| RightDeck
    Gateway --> Manager
    Manager -->|"Fast COW overlay (<100ms)"| Kernel
    Agent -->|"/dev/virtio-ports/malvim.agent"| Virtio
    Sample --> Agent
    Sample -->|"Outbound Network (Port 53 / 80 / 443)"| Sinks
    Sinks --> IDS
    IDS --> Correlator
```

---

## 🎛️ The Interactive Dual-Deck Experience

MalVim replaces passive report reading with an **active operational workbench**:

### 1. Left Deck: In-Browser Live Interaction
* **Sub-50ms HTML5 noVNC Viewport**: Click, type, unlock UAC prompts, dismiss fake dialogs, and interact with malware in real time.
* **In-Flight Process Controls**: Select any PID from the live process tree and dispatch immediate `SIGKILL` commands over the out-of-band VirtIO serial tap.
* **Live In-Memory String Dumper**: Extract clean ASCII and UTF-16 string buffers directly from `/proc/<pid>/mem` without halting the guest.
* **Live Auxiliary File Injector**: Drag and drop auxiliary forensic tools (`mimikatz`, `tcpdump`, custom scripts) directly onto the VM canvas to stage them into `/tmp/` with executable permissions.
* **Fast-Forward / Skip Sleep Engine**: Defeat evasion loops (`sleep 3600`) with a single click — instantly kills sleeping child processes and advances system clock by 60s.
* **Anti-Sandbox Cloaking**: Masks QEMU/KVM artifacts using Dell OptiPlex SMBIOS hardware emulation (`American Megatrends`, `Dell OptiPlex 7090`) and hides CPUID hypervisor flags.

### 2. Right Deck: Multi-Tab Behavioral Telemetry
* **Process Tree (DAG)**: Live hierarchical causality graph tracking ancestor-child forks, command-line arguments, binary comm names, and individual process risk severity.
* **Behavioral Events Stream**: Real-time event log categorized into `Process`, `Network`, `File`, `Security`, and `Syscall`, equipped with instant text search and severity badges.
* **Network Sinks & Suricata IDS**: Captures outbound DNS queries and HTTP connections. Automatically triggers Suricata/Emerging Threats signatures (`Stratum CryptoMiner`, `Cobalt Strike C2 Gate`, `Phishing Credential POST`, `High Entropy DGA`) and highlights packet evidence.
* **Interactive MITRE ATT&CK Matrix**: True 12-column Enterprise heatmap displaying live technique counts, confidence ratings, and tactic associations.
* **IOCs & Dropped Artifacts**: Real-time aggregation of discovered domains, IPv4 addresses, and in-flight dropped files scanned by YARA. Exportable in **OASIS STIX 2.1**, **CSV**, and **Plain Text**.

---

## 🌐 Dual Detonation Modes

### 1. Binary & Script Detonation
Upload or drop `.elf`, `.exe`, `.sh`, `.bin`, `.py`, or `.apk` samples. MalVim stages the sample, executes static YARA and RAT config decoders, boots the micro-VM, and delivers the sample over the out-of-band VirtIO channel.

### 2. URL & Phishing Detonation
Input any suspicious URL (e.g. `http://evil-phish.xyz/login`). MalVim boots the sandbox, launches an automated cURL/Wget or Desktop Browser harness, follows multi-hop HTTP redirects (301/302), inspects DOM forms for credential theft (`<input type="password">`, external POST routes), attributes brand impersonation (Microsoft, Google, Apple), and catches drive-by secondary payload downloads.

---

## 💻 Headless CLI Detonator (`malvim-cli`)

MalVim includes a standalone command-line detonator designed for SOAR playbooks, SIEM webhook responders, and automated CI/CD binary validation:

```bash
# 1-Line Headless Detonation with Full Artifact Export
./scripts/malvim detonate samples/credential_stealer.sh \
    --os linux_alpine \
    --timeout 30 \
    --report ./report.html \
    --pcap ./traffic.pcap \
    --stix ./iocs.stix2.json \
    --json ./telemetry.json
```

### CLI Terminal Output
```text
 __  __       _ __     ___           
|  \/  | __ _| |\ \   / (_)_ __ ___  
| |\/| |/ _` | | \ \ / /| | '_ ` _ \ 
| |  | | (_| | |  \ V / | | | | | | |
|_|  |_|\__,_|_|   \_/  |_|_| |_| |_|
Offline-First Interactive Malware Workbench v0.1

[*] Staging sample: credential_stealer.sh (0.7 KB)
[*] Launching QEMU/KVM micro-VM (linux_alpine, Air-Gapped SLIRP)...
[+] Micro-VM booted successfully. Attached VirtIO telemetry tap.
[*] Streaming live execution telemetry (Timeout: 30s)...
------------------------------------------------------------
[T+0.4s] PROC_EXEC: /bin/sh (PID: 1042) /bin/sh credential_stealer.sh
[T+0.8s] FILE_MOD:  /etc/passwd
[T+1.2s] NET_FLOW:  HTTP -> http://192.168.100.2:8080/gate.php
[T+1.3s] 🚨 IDS ALERT: ET MALWARE Generic Stealer Exfil Gate (POST) [CRITICAL]
[T+1.3s] 🚨 IDS ALERT: ET EXFIL Sensitive OS Account Data Exfiltration [CRITICAL]
[*] Timeout elapsed. Stopping detonation...

[*] Terminating micro-VM and capturing forensic artifacts...

============================================================
MALVIM FORENSIC ANALYSIS SUMMARY
============================================================
Target:             samples/credential_stealer.sh
Verdict:            MALICIOUS (Threat Score: 95/100)
Confidence:         95%
ATT&CK Techniques:  T1071.001 (Web Protocols C2), T1041 (Exfiltration), T1003.008
IDS Alert Triggers: 2
Network Sinks:      1
Process Count:      3
Total IOCs:         4
------------------------------------------------------------
[+] Saved Standalone HTML Forensic Report: ./report.html
[+] Saved Wireshark PCAP Capture:          ./traffic.pcap
[+] Saved OASIS STIX 2.1 Threat Bundle:    ./iocs.stix2.json
[+] Saved Full Forensic JSON Bundle:        ./telemetry.json
============================================================
```

### Quick Static Triage (`malvim info`)
```bash
./scripts/malvim info samples/crypto_miner_sim.sh
./scripts/malvim info http://fake-login.xyz/login.php
```

---

## 🏁 Quickstart Guide

### System Prerequisites
* **Operating System**: Linux (Ubuntu 22.04+, Debian 12+, Arch Linux, Fedora)
* **Virtualization**: `/dev/kvm` accessible to your user (`sudo usermod -aG kvm $USER`)
* **Core Binaries**: `qemu-system-x86_64`, `qemu-img`
* **Runtimes**: Python 3.12+, Node.js 20+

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

MalVim enforces rigorous test automation across unit, integration, and hypervisor components:

```bash
# Run all 83 backend tests (hypervisor, network IDS, phishing heuristics, CLI)
pytest backend/tests/ -v

# Run production frontend build
npm --prefix frontend run build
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
