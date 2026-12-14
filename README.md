<div align="center">

# MalVim (OpenWare)

**Air-Gapped, Rootless Interactive Malware Analysis Workbench**

[![CI](https://github.com/kripy17/MalVim/actions/workflows/ci.yml/badge.svg)](https://github.com/kripy17/MalVim/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue?style=flat-square&logo=python)](https://python.org)
[![React 19](https://img.shields.io/badge/react-19-61dafb?style=flat-square&logo=react)](https://react.dev)
[![Hypervisor](https://img.shields.io/badge/hypervisor-QEMU%20%2F%20KVM-orange?style=flat-square)](https://www.qemu.org)
[![CyberChef](https://img.shields.io/badge/cyberchef-v11.6.0%20(350%2B%20ops)-purple?style=flat-square)](https://gchq.github.io/CyberChef/)

<p>
  Execute suspicious binaries and phishing URLs inside disposable userspace QEMU/KVM micro-VMs,<br/>
  interact with live guest desktops over an authenticated noVNC RFB proxy, decrypt HTTPS C2 traffic locally,<br/>
  spring zero-false-positive Honey-Vault traps, un-hollow memory into Ghidra-ready EXEs, and export SOC artifacts —<br/>
  <strong>zero cloud uploads, zero root daemons required</strong>.
</p>

[Screenshots](#screenshots) • [Capabilities](#core-capabilities) • [Architecture](#system-architecture) • [Quickstart](#quickstart) • [CLI](#headless-cli-malvim) • [Contributing](CONTRIBUTING.md) • [Security](SECURITY.md)

<br/>

<img src="docs/images/cockpit-live.png" alt="MalVim Analyst Cockpit Live Detonation" width="900"/>

</div>

---

## Why MalVim?

Security teams and threat researchers often face a trade-off between **usability** and **confidentiality**:

* **Commercial Cloud Sandboxes** upload internal binaries, proprietary code, and embedded credentials to shared cloud infrastructure.
* **Legacy Local Sandboxes** rely on root daemons, fragile host-only network bridges, and post-run batch screenshots rather than real-time interactive triage.

**MalVim** runs entirely locally in userspace (`/dev/kvm` + QEMU SLIRP + VirtIO Serial), combining interactive split-pane visibility with automated behavioral forensics, transparent Ghost C2/MITM responders, and enterprise SOC exports.

---

## Screenshots

<table>
  <tr>
    <td width="50%" align="center">
      <strong>HTTPS MITM &amp; Browser URL Detonation</strong><br/>
      <img src="docs/images/https-mitm-chromium.png" alt="Live HTTPS MITM Chromium in Screen noVNC"/>
    </td>
    <td width="50%" align="center">
      <strong>Data Mode &amp; Process Details Drawer</strong><br/>
      <img src="docs/images/max-data-inspector.png" alt="Data Mode and Process Inspector Drawer"/>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>Pre-Flight Triage &amp; Detonation Launcher</strong><br/>
      <img src="docs/images/welcome-dashboard.png" alt="Welcome Dashboard"/>
    </td>
    <td width="50%" align="center">
      <strong>Executive Forensic Dossier &amp; ATT&amp;CK Matrix</strong><br/>
      <img src="docs/images/forensic-dossier.png" alt="Executive Forensic Dossier"/>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <strong>Local SQLite Threat Vault</strong><br/>
      <img src="docs/images/threat-vault.png" alt="Local Threat Vault"/>
    </td>
    <td width="50%" align="center">
      <strong>Vendored Offline GCHQ CyberChef Studio</strong><br/>
      <img src="docs/images/cyberchef-studio.png" alt="Offline CyberChef Studio"/>
    </td>
  </tr>
</table>

---

## Core Capabilities

| Capability | Details |
| :--- | :--- |
| **Interactive Sandbox Cockpit** | `Split`, `Screen` (`max_vm`), `Data` (`max_data`), and `BroadcastChannel` pop-out window modes. Integrated `Screen (noVNC)` over authenticated WS RFB proxy (`/api/v1/sessions/{id}/vnc`) with Fit / 1:1 native scaling, symbol-aware X11 clipboard injection, `ResizeObserver` viewport sync, and live X11 execution console mirroring. |
| **Tracerless & Syscall Telemetry** | Choose per-session **`strace -f`** or **`tracerless`** (`TracerPid == 0`, Linux Netlink `ProcConnector` + `fanotify`) alongside VirtIO Serial JSON telemetry, `/proc/<pid>/mem` dumps, and anti-spoofing infra attribution. |
| **Ghost C2 & HTTPS MITM Engine** | Rootless SLIRP `guestfwd` (`socat`) + catch-all `RawC2SinkServer`, TCP/UDP `DnsSink` (`198.51.100.2`), dynamic leaf + public `MalVim Root CA` sync (`guest/ca.crt`, Chromium SPKI pinning, `update-ca-certificates`), `HttpsMitmProxy`, JA3 PCAP correlation, and custom C2 payload responses. |
| **Honey-Vault Decoy Traps** | Pre-seeded realistic canaries (`~/.aws/credentials`, browser `Login Data`, KeePass `.kdbx`, SSH keys, `wallet.dat`) with `fanotify` read/write detection and instant `100/100 MALICIOUS` alerting. |
| **Anti-Analysis Cloaking** | Unmounts bootstrap `9p` share, generates per-boot random `hostname` & `/etc/machine-id`, randomizes SMBIOS OEM profiles (`Dell OptiPlex`, `Lenovo ThinkCentre`, `HP EliteDesk`), seeds workstation artifacts, and tracks timing/debugger/input evasion tricks. |
| **Memory & RAT Extraction** | In-flight guest `/proc/<pid>/mem` hex viewer + PE Memory Un-Hollower ("Carve-to-EXE") + static/memory extractors (AsyncRAT, AgentTesla, Remcos, Lumma, RedLine, Cobalt Strike, Mirai). |
| **COW Micro-Checkpoints & Bridges** | `<500ms` QMP `savevm`/`loadvm` time-travel branching plus 1-click host loopback SSH (`127.0.0.1:22xx`) and `.rdp` (`127.0.0.1:3389x`) bridges. |
| **RBAC, Air-Gap & SIEM Exports** | Dual-mode API key / JWT `HttpOnly` cookie auth, fail-closed admin gate on `network_mode="controlled_egress"`, signed `.openware` case bundles, STIX 2.1, YARA/Sigma/Suricata synthesis, Palo Alto/Fortinet EDL `/api/v1/intel/blocklist.txt`, and Splunk/Elastic/Sentinel/Cortex dispatchers. |

---

## System Architecture

```mermaid
flowchart TD
    subgraph UI["Analyst Cockpit (React 19 + TypeScript + Tailwind v4)"]
        Layout["Split / Screen / Data / Pop-Out Layouts + Compact 6-Col Sub-Views"]
        VNC["VncDeck: Authenticated noVNC RFB Proxy + Guest Shell + 400ms Checkpoints"]
        Causality["CausalityDeck: Process DAG + Forensics Drawer + HTTP/TLS Inspector"]
        Chef["Vendored GCHQ CyberChef v11.6.0 (Offline, 350+ Ops)"]
    end

    subgraph Host["Host Hypervisor Backend (FastAPI Single-Worker + Python 3.12 + Userspace KVM)"]
        Gateway["REST / SSE / WS Gateway (/api/v1/sessions, /intel, /vault · RBAC)"]
        Controller["SessionManager (COW Overlays, Active-Session SQLite Registry, QMP)"]
        VirtioTap["VirtIO Serial Demuxer + strace / Netlink / fanotify + /proc/<pid>/mem"]
        GhostC2["Ghost C2 Mirage (HttpSink, HttpsMitmProxy, RawC2SinkServer, Tcp/Udp DnsSink)"]
        Engines["Honey-Vault · Evasion Radar · PE Un-Hollower · RAT Buster · Rule Synthesizer"]
        Vault["SQLite Threat Vault + EDL Blocklist + SIEM/SOAR + .openware Bundles"]
    end

    subgraph Guest["Disposable Micro-VM (linux_alpine 512M · linux_ubuntu 1024M · windows_10 4096M)"]
        Kernel["QEMU Micro-VM (restrict=on by default, sanitized SMBIOS/host identity)"]
        Agent["In-Guest Agent (/usr/local/bin/agent.py + X11 /tmp/.malvim_exec.log mirror)"]
        Canaries["Honey-Vault Decoys & Benign Workstation Artifacts"]
        Payload["Binary (.elf/.exe/.sh/.py) OR URL (Chromium / surf)"]
    end

    UI <-->|"RFB WebSocket (/vnc) & SSE (/events)"| Gateway
    UI <-->|"Loopback SSH (:22xx) / RDP (:3389x)"| Kernel
    Agent -->|"VirtIO Serial Telemetry"| VirtioTap
    VirtioTap --> Engines
    VirtioTap --> Gateway
    Payload -->|"DNS + HTTP/HTTPS + Raw TCP"| GhostC2
    GhostC2 --> Engines
    Controller -->|"QMP savevm / loadvm"| Kernel
    Vault --> Gateway
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for deep backend, guest-agent, networking, and security internals.

---

## Workspaces

1. **Welcome / Pre-Flight Triage (`/welcome`)** — Drag-and-drop binaries, URLs, or password-protected archives (`.zip`/`.7z`) with instant static triage and OS presets.
2. **Threat Vault (`/vault`)** — Searchable local SQLite archive of sessions, IOCs, PCAPs, artifacts, and `.openware` bundle import/export.
3. **Interactive Sandbox Cockpit (`/sandbox`)** — Live `Screen (noVNC)`, `Terminal (Guest Shell)`, Process Tree, Causality Tabs (`Processes`, `Events`, `Network`, OS-aware `Registry`, `IOCs`, `ATT&CK`, `Forensics`), and compact Network/Files/Debug tables.
4. **Executive Forensic Report (`/report`)** — Printable white-paper dossier, MITRE ATT&CK matrix, STIX 2.1 export, PDF/HTML/JSON reports, and Jira/ServiceNow SOC tickets.
5. **Differential Matrix (`/differential`)** — Side-by-side behavioral diff across two detonations or OS profiles.
6. **Threat Intel Hub (`/intel`)** — Deduplicated IOC radar + live Palo Alto / Fortinet / pfSense EDL blocklist feed.
7. **CyberChef Studio (`/cyberchef`)** — Offline 350+ operation decoder workbench paired with In-Cockpit Quick-Bake.
8. **Retrospective Threat Hunter (`/retro-hunt`)** — Offline YARA and IOC sweeps across archived Vault artifacts and PCAPs.
9. **Purple Team Benchmark (`/purple-team`)** — Automated technique coverage evaluation against telemetry events.
10. **Cluster Dashboard (`/cluster`)** — Distributed worker pool monitoring, priority queueing, OSINT harvester status, and audit logs.
11. **Settings & Diagnostics (`/settings`)** — Timeout profiles, SIEM/SOAR webhook configuration, Vault retention cleanup, and `doctor` diagnostics.

---

## Quickstart

### Prerequisites (Linux Host)

* **OS**: Ubuntu 22.04+ / Debian 12+ / Arch Linux / Fedora
* **Virtualization**: Hardware KVM (`/dev/kvm` access: `sudo usermod -aG kvm $USER`)
* **System Packages**: `qemu-system-x86_64`, `qemu-img`, `socat`, `genisoimage`, `e2fsprogs` (`debugfs`), `tcpdump`, `tesseract-ocr`
* **Runtimes**: Python 3.12+ and Node.js 20+

```bash
# Ubuntu / Debian host packages
sudo apt-get update && sudo apt-get install -y \
  qemu-system-x86 qemu-utils socat genisoimage e2fsprogs tcpdump tesseract-ocr
```

### Clone, Install & Build Guest Images

```bash
git clone https://github.com/kripy17/MalVim.git
cd MalVim

# Optional: inspect .env.example and copy to .env if overriding defaults
cp .env.example .env

# Python backend virtualenv
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Frontend dependencies & production bundle
npm --prefix frontend ci
npm --prefix frontend run build

# Build golden read-only (0444) Alpine Linux guest image (+ Chromium X11 desktop)
./guest/build_image.sh

# Optional: build Ubuntu 24.04 desktop base image + cloud-init seed ISO
./guest/build_ubuntu.sh --build
python guest/make_cidata_iso.py
```

### Verify Host Readiness & Launch

```bash
# Check KVM, QEMU, socat, disks, and WAL health
PYTHONPATH=backend .venv/bin/python -m app.cli.doctor --json

# Development mode (FastAPI reload on :8000 + Vite HMR on :5173)
./scripts/dev.sh

# Or standalone production gateway (serves built frontend/dist + API on 127.0.0.1:8000)
./scripts/dev.sh --prod
```

> **Note**: Always run Uvicorn with `--workers 1` (`SessionManager._sessions`, QMP control sockets, and port allocations live in-process). On first startup with auth enabled and no static env keys set, MalVim writes CSPRNG credentials (`0600`) to `~/.malvim/secrets.env` — copy `MALVIM_ADMIN_API_KEY` or `MALVIM_ANALYST_API_KEY` from there to sign into the UI modal.

### Docker Deployment

Production appliance manifests live in [Dockerfile](Dockerfile), [docker-compose.yml](docker-compose.yml), and [deploy/](deploy/):

```bash
cp .env.example .env
# Edit secrets in .env cleanly, then launch with /dev/kvm passthrough:
docker compose up --build
```

---

## Headless CLI (`malvim`)

```bash
# Detonate a binary and export HTML, PCAP, STIX 2.1, and JSON telemetry
./scripts/malvim detonate samples/credential_stealer.sh \
    --os linux_alpine \
    --timeout 300 \
    --report ./report.html \
    --pcap ./traffic.pcap \
    --stix ./iocs.stix2.json \
    --json ./telemetry.json

# Instant static triage (hashes, entropy, YARA, PE/ELF headers, strings)
./scripts/malvim info samples/crypto_miner_sim.sh
```

---

## Verification & CI

```bash
# 1. Full backend test suite
PYTHONPATH=backend .venv/bin/pytest backend/tests -q

# 2. Frontend TypeScript check + Vite production build
npm --prefix frontend run build

# 3. Host toolchain check
PYTHONPATH=backend .venv/bin/python -m app.cli.doctor --json
```

---

## Documentation & Community

* [Architecture Internals](docs/ARCHITECTURE.md)
* [Contributing Guide](CONTRIBUTING.md)
* [Security Policy & Responsible Disclosure](SECURITY.md)
* [Code of Conduct](CODE_OF_CONDUCT.md)
* [MIT License](LICENSE)
