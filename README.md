<div align="center">

# MalVim

**Air-Gapped, Rootless Interactive Malware Analysis Workbench** *(powered by the OpenWare forensic engine)*

[![CI](https://github.com/kripy17/MalVim/actions/workflows/ci.yml/badge.svg)](https://github.com/kripy17/MalVim/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.12-blue?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/backend-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React 19](https://img.shields.io/badge/frontend-React%2019-61dafb?style=flat-square&logo=react&logoColor=black)](https://react.dev)
[![Hypervisor](https://img.shields.io/badge/hypervisor-QEMU%20%2F%20KVM-orange?style=flat-square)](https://www.qemu.org)
[![CyberChef](https://img.shields.io/badge/cyberchef-v11.6.0%20(350%2B%20ops)-purple?style=flat-square)](https://gchq.github.io/CyberChef/)

<p>
  Detonate binaries, scripts, and phishing URLs inside disposable userspace QEMU/KVM micro-VMs,<br/>
  control live guest desktops over an authenticated noVNC RFB proxy, decrypt HTTPS C2 locally,<br/>
  spring zero-false-positive Honey-Vault traps, un-hollow memory into Ghidra-ready EXEs, and export SOC artifacts —<br/>
  <strong>zero cloud uploads, zero root daemons required</strong>.
</p>

[Screenshots](#screenshots) ·
[Capabilities](#core-capabilities) ·
[Architecture](#system-architecture) ·
[OS Profiles](#guest-os-profiles) ·
[Workspaces](#workspaces-and-shortcuts) ·
[Quickstart](#quickstart) ·
[CLI &amp; MCP](#headless-cli-and-mcp-server) ·
[Security](#security-and-isolation-model)

<br/>

<img src="docs/images/cockpit-live.png" alt="MalVim Analyst Cockpit during live malware detonation" width="920"/>

<sub><strong>Split-Pane Analyst Cockpit:</strong> Live noVNC guest desktop &amp; Shell alongside real-time VirtIO Process DAG, compact HTTP/TLS/DNS tables, and behavioral scoring.</sub>

</div>

---

## Why MalVim?

DFIR and threat research teams usually face a forced trade-off between **interactivity** and **confidentiality**:

| Approach | Interactive Desktop & MITM | Rootless & Local | Zero Cloud Leakage | Micro-Checkpoints & Un-Hollowing |
| :--- | :---: | :---: | :---: | :---: |
| **Commercial Cloud Sandboxes** | ✅ | ❌ | ❌ *(Uploads samples)* | Partial |
| **Legacy Local Sandboxes** | ❌ *(Batch screenshots)* | ❌ *(Root daemons / bridges)* | ✅ | ❌ |
| **MalVim (OpenWare)** | ✅ *(Authenticated noVNC + MITM)* | ✅ *(`/dev/kvm` + SLIRP + VirtIO)* | ✅ *(100% offline-first)* | ✅ *(`<500ms` QMP + Carve-to-EXE)* |

MalVim runs entirely in unprivileged userspace, combining responsive browser interaction with automated kernel/user-mode telemetry, transparent Ghost C2 responders, and enterprise SOC exports.

---

## Screenshots

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <strong>HTTPS MITM &amp; Browser URL Detonation</strong><br/>
      <img src="docs/images/https-mitm-chromium.png" alt="Live HTTPS MITM Chromium in Screen noVNC"/><br/>
      <sub>Guest Chromium trusts the public <code>MalVim Root CA</code> (SPKI-pinned) while <code>HttpsMitmProxy</code> decrypts C2 &amp; phishing requests live.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <strong>Data Mode &amp; Process Forensics Drawer</strong><br/>
      <img src="docs/images/max-data-inspector.png" alt="Data Mode and Process Inspector Drawer"/><br/>
      <sub><code>100% Data</code> layout with slide-over Process Inspector: command lines, live <code>/proc/&lt;pid&gt;/mem</code> dumps, strings, and ATT&amp;CK mapping.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <strong>Pre-Flight Triage &amp; Detonation Launcher</strong><br/>
      <img src="docs/images/welcome-dashboard.png" alt="Welcome Dashboard"/><br/>
      <sub>Drag-and-drop binaries, URLs, or password-protected <code>.zip</code>/<code>.7z</code> archives with instant hashing, entropy, YARA, and OS profile selection.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <strong>Executive Forensic Dossier &amp; ATT&amp;CK Matrix</strong><br/>
      <img src="docs/images/forensic-dossier.png" alt="Executive Forensic Dossier"/><br/>
      <sub>Printable dossier consolidating verdict score, Honey-Vault / ransomware alerts, MITRE ATT&amp;CK heatmap, synthesized rules, and SOC tickets.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <strong>Local SQLite Threat Vault</strong><br/>
      <img src="docs/images/threat-vault.png" alt="Local Threat Vault"/><br/>
      <sub>Searchable local archive indexing sessions, IOCs, PCAPs, dropped artifacts, and verifiable <code>.openware</code> case bundles.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <strong>Vendored Offline GCHQ CyberChef Studio</strong><br/>
      <img src="docs/images/cyberchef-studio.png" alt="Offline CyberChef Studio"/><br/>
      <sub>Client-side GCHQ CyberChef v11.6.0 (350+ operations) wired to 1-click Quick-Bake buttons in Network, Memory, and YARA views.</sub>
    </td>
  </tr>
</table>

---

## Core Capabilities

| Capability | What It Does |
| :--- | :--- |
| **Interactive Sandbox Cockpit** | Switch between `Split`, `Screen` (`max_vm`), `Data` (`max_data`), and `BroadcastChannel` pop-out dual-screen modes. Connects to QEMU VNC via an authenticated WebSocket RFB proxy (`/api/v1/sessions/{id}/vnc`) with Fit / 1:1 native scaling, `ResizeObserver` viewport sync, symbol-aware X11 paste, live X11 execution mirroring, keyframe-anchored analyst note pinning (`Pin Note`), and honest `0`-technique ATT&amp;CK empty-state reporting. |
| **Tracerless &amp; `strace -f` Telemetry** | Choose per-session **`strace -f`** or **`tracerless`** (`TracerPid == 0`, Linux Netlink `ProcConnector` + `fanotify`) alongside VirtIO Serial JSON telemetry, contained `/proc/<pid>/mem` `T1 <-> T2` live memory diffing, `qemu-user` IoT binary translation + Telnet/Mirai traps, and strict `actor.exe` anti-spoofing attribution. |
| **Ghost C2 &amp; HTTPS MITM Engine** | Rootless SLIRP `guestfwd` (`socat` TCP relays, DNS separated on `.3` for `libslirp <= 4.7` compatibility) + catch-all `RawC2SinkServer`, TCP/UDP `DnsSink` (`198.51.100.2`), live leaf + public CA sync (`guest/ca.crt`), `HttpsMitmProxy`, JA3 PCAP correlation, and interactive C2 response crafting. |
| **Honey-Vault Canary Traps** | Seeds realistic decoy files (`~/.aws/credentials`, browser `Login Data`, KeePass `.kdbx`, SSH keys, `wallet.dat`) monitored via `fanotify` read/write events for instant zero-false-positive `100/100 MALICIOUS` alerting. |
| **Anti-Analysis Cloaking** | Unmounts bootstrap `9p` shares post-staging, generates per-boot random hostnames &amp; `/etc/machine-id`, rotates SMBIOS OEM hardware profiles (`Dell OptiPlex`, `Lenovo ThinkCentre`, `HP EliteDesk`), seeds workstation clutter, and tracks evasion triggers. |
| **Memory &amp; RAT Extraction** | In-flight guest `/proc/<pid>/mem` hex viewer + PE Memory Un-Hollower ("Carve-to-EXE") + static/memory extractors for AsyncRAT, AgentTesla, Remcos, Lumma, RedLine, Cobalt Strike, and Mirai. |
| **COW Micro-Checkpoints &amp; Bridges** | Sub-500ms QMP `savevm`/`loadvm` time-travel branching plus 1-click host loopback SSH (`127.0.0.1:22xx`) and `.rdp` (`127.0.0.1:3389x`) bridges. |
| **RBAC, Air-Gap &amp; SOC Exports** | Dual-mode API key / JWT `HttpOnly` cookie auth, fail-closed admin gate on `network_mode="controlled_egress"`, bounded `413` streaming uploads + path-contained session/artifact handling, tar/symlink-hardened HMAC `.openware` bundles with full `notes.json` + Vault sync, unified IOC/sink normalization across STIX 2.1 / MISP 2.4 / OpenIOC 1.1, cache-fresh Executive PDF dossiers (`.report.pdf.sha256`), Palo Alto/Fortinet EDL (`/api/v1/intel/blocklist.txt`), `yara-python`/Sigma benign-corpus benchmarking, and SSRF-validated (`follow_redirects=False`) SIEM/webhook dispatchers. |

---

## System Architecture

```mermaid
flowchart TD
    subgraph UI["Analyst Cockpit (React 19 + TypeScript + Tailwind CSS v4)"]
        Layout["Split / Screen / Data / Pop-Out Layouts + Streamlined Telemetry Tables"]
        VNC["VncDeck: Authenticated noVNC Proxy + Guest Shell + QMP Checkpoints"]
        Causality["CausalityDeck: Process DAG + Forensics Drawer + HTTP/TLS Inspector"]
        Chef["Vendored GCHQ CyberChef v11.6.0 (Offline, 350+ Ops)"]
    end

    subgraph Host["Host Hypervisor Backend (Single-Worker FastAPI + Python 3.12 + Userspace KVM)"]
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

Deep subsystem internals, sequence diagrams, and state machines live in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Guest OS Profiles

| Profile | Default RAM | Desktop &amp; Browser | In-Guest Instrumentation | Builder Script |
| :--- | :---: | :--- | :--- | :--- |
| `linux_alpine` | `512` MB | X11 + Openbox (`vt1`) + Chromium (`--ignore-certificate-errors-spki-list`) | `agent.py`, `strace -f`, Netlink `ProcConnector`, `fanotify`, `/proc/<pid>/mem`, `iptables` NAT (HTTP/HTTPS/DNS/Telnet/Mirai), `qemu-user` (`arm`, `arm64`, `mips`, `mipsel`, `i386`) | [`guest/build_image.sh`](guest/build_image.sh) |
| `linux_ubuntu` | `1024` MB | X11 + Openbox (`vt7`) + WebKitGTK `surf` + `cloud-init` (`cidata_ubuntu.iso`) | Same full Linux telemetry stack (`agent.py`, `strace -f`, Netlink, `fanotify`, `iptables` NAT) | [`guest/build_ubuntu.sh`](guest/build_ubuntu.sh) + [`guest/make_cidata_iso.py`](guest/make_cidata_iso.py) |
| `linux_arm` / `linux_arm64` / `linux_mips` / `linux_mipsel` / `linux_x86` | `512–1024` MB | Linux micro-VM backed by `qemu-user` binary translation | Automatic ELF `e_machine` / endianness routing under `strace -f` / Netlink + `TelnetTrapServer` (`:23`/`:2323`) & `MiraiCncServer` (`:48101`) | [`backend/app/hypervisor/multiarch_runner.py`](backend/app/hypervisor/multiarch_runner.py) |
| `windows_10` | `4096` MB *(enforced)* | Windows q35 + Hyper-V enlightenments + Native Loopback RDP | `win_agent.py` / `win_agent.ps1` + Sysmon + Registry / RWX capture + `unattend.iso` automation | [`guest/build_windows.sh`](guest/build_windows.sh) + [`guest/make_unattend_iso.py`](guest/make_unattend_iso.py) |

---

## Workspaces and Shortcuts

| Route | Workspace | Purpose |
| :--- | :--- | :--- |
| `/welcome` | **Pre-Flight Triage** | Drag-and-drop files, URLs, or encrypted `.zip`/`.7z` archives; instant static metadata &amp; OS presets |
| `/sandbox` | **Analyst Cockpit** | Live `Screen (noVNC)`, `Terminal (Guest Shell)`, Process DAG, Causality Tabs, Network/Files/Debug tables |
| `/vault` | **Threat Vault** | Searchable SQLite session archive, IOCs, PCAPs, artifacts, and `.openware` import/export |
| `/report` | **Forensic Dossier** | Printable executive report, ATT&amp;CK heatmap, Honey-Vault/Ransomware cards, STIX 2.1, PDF/HTML/JSON, SOC tickets |
| `/differential` | **Differential Matrix** | Side-by-side behavioral diff across two detonations or OS profiles |
| `/intel` | **Threat Intel Hub** | Deduplicated IOC radar + live firewall EDL feed (`/api/v1/intel/blocklist.txt`) |
| `/tools/cyberchef` | **CyberChef Studio** | Full offline GCHQ CyberChef v11.6.0 (`350+` ops) integrated with Cockpit Quick-Bake |
| `/tools/retro-hunt` | **Retrospective Hunter** | Offline YARA &amp; IOC sweeps across archived Vault artifacts and PCAPs |
| `/tools/purple-team` | **Purple Team Benchmark** | Automated detection coverage scoring against recorded session telemetry |
| `/tools/cluster` | **Cluster Dashboard** | Distributed worker pool monitoring, priority queueing, OSINT harvester, and admin audit logs |
| `/settings` | **Settings &amp; Diagnostics** | Timeout profiles, SIEM/SOAR webhook configuration, Vault retention cleanup, and `doctor` health checks |

**Keyboard Shortcuts** *(outside inputs and VNC canvas)*:
* `Ctrl+K` / `Cmd+K` — Open Command Palette
* `1` / `2` / `3` / `4` — Jump to Welcome / Vault / Sandbox / Report
* `+` — Open Detonate Modal · `?` — Hotkey Help · `Esc` — Close Modal

---

## Quickstart

### 1. Host Prerequisites (Linux)

* **OS**: Ubuntu 22.04+ / Debian 12+ / Arch Linux / Fedora
* **Virtualization**: `/dev/kvm` access (`sudo usermod -aG kvm $USER`, then re-login)
* **Packages**: `qemu-system-x86_64`, `qemu-img`, `socat`, `genisoimage`, `e2fsprogs` (`debugfs`), `tcpdump`, `tesseract-ocr`, `poppler-utils` (`pdftotext`)
* **Runtimes**: Python `3.12+` and Node.js `20+`

```bash
# Ubuntu / Debian host packages
sudo apt-get update && sudo apt-get install -y \
  qemu-system-x86 qemu-utils socat genisoimage e2fsprogs tcpdump tesseract-ocr poppler-utils
```

### 2. Install Backend, Frontend &amp; Guest Images

```bash
git clone https://github.com/kripy17/MalVim.git
cd MalVim

# Optional: inspect .env.example and copy to .env if customizing paths/auth
cp .env.example .env

# Python environment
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

### 3. Verify Host Readiness &amp; Launch

```bash
# Verify KVM, QEMU, socat, free disk, and WAL status
PYTHONPATH=backend .venv/bin/python -m app.cli.doctor --json

# Development mode (FastAPI --reload on :8000 + Vite HMR on :5173)
./scripts/dev.sh

# Standalone production mode (serves built frontend/dist + API on 127.0.0.1:8000)
./scripts/dev.sh --prod
```

> **Important**: Run Uvicorn with `--workers 1` because active QEMU session handles, QMP sockets, and dynamic port allocations live in-process. When `MALVIM_AUTH_ENABLED=true` and static API keys are unset, MalVim auto-generates CSPRNG credentials (`0600`) in `~/.malvim/secrets.env` on first boot — copy `MALVIM_ADMIN_API_KEY` or `MALVIM_ANALYST_API_KEY` into the UI login modal.

> **Observability**: Unauthenticated `GET /health` reports liveness, unauthenticated `GET /ready` verifies ThreatVault SQLite responsiveness, `sessions_dir` writability, and `QEMU_BIN` availability (`200` / `503`), and authenticated `GET /metrics` (`require_analyst`) exports Prometheus text metrics (`text/plain; version=0.0.4`).

### 4. Docker Deployment

Production appliance manifests live in [Dockerfile](Dockerfile), [docker-compose.yml](docker-compose.yml), and [deploy/](deploy/):

```bash
cp .env.example .env
# Populate secrets in .env (or let runtime CSPRNG write ~/.malvim/secrets.env), then start:
docker compose up --build
```

### 5. Environment Configuration (`.env.example`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `MALVIM_AUTH_ENABLED` | `true` | Enforce `X-API-Key`, Bearer JWT, and `HttpOnly` cookie RBAC across protected routers |
| `MALVIM_TEST_AUTH_BYPASS` | `0` | Must stay `0` in real deployments (`1` is reserved for automated test suites) |
| `MALVIM_ADMIN_API_KEY` / `MALVIM_ANALYST_API_KEY` | *(auto-generated)* | Static RBAC keys; when omitted, CSPRNG keys are written (`0600`) to `MALVIM_SECRETS_FILE` |
| `MALVIM_JWT_SECRET` / `MALVIM_BUNDLE_SIGNING_KEY` | *(auto-generated)* | HMAC signing keys for short-lived JWTs and `.openware` integrity manifests |
| `OPENWARE_CORS_ORIGINS` | Loopback origins | Comma-separated allowed browser origins (`*` wildcard is rejected) |
| `MALVIM_ALLOW_CONTROLLED_EGRESS` | `0` | Must be `1` **and** called by an `admin` key to permit `network_mode="controlled_egress"` |
| `MALVIM_ALLOW_PRIVATE_SIEM_TARGETS` | `0` | Set `1` to permit private RFC1918 / loopback SIEM or webhook URLs (keep `0` in prod) |
| `MALVIM_MOCK_OSINT_FEED` | `0` | Set `0` for live Abuse.ch OSINT polling or offline errors; `1` for test fixtures |
| `MALVIM_MAX_SAMPLE_UPLOAD_BYTES` | `134217728` | Maximum sample/artifact upload ceiling (`128 MiB`); oversized uploads abort with HTTP `413` |
| `MALVIM_WEBHOOK_URL` / `MALVIM_WEBHOOK_FORMAT` / `MALVIM_WEBHOOK_MIN_SCORE` | `""`, `auto`, `0` | Default outbound Slack/Discord/SIEM webhook target, payload format, and minimum trigger score |
| `MALVIM_IMAGE_DIR` / `MALVIM_VAULT_DB_PATH` / `MALVIM_SESSIONS_DIR` | `./guest/images`, `~/.malvim/vault.db`, `/tmp/malvim/sessions` | Storage paths for golden base disks, SQLite Vault, and ephemeral session overlays |

---

## Headless CLI and MCP Server

### Headless CLI (`./scripts/malvim`)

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

### Model Context Protocol (MCP) Server (`app.mcp.server`)

MalVim includes a stdio JSON-RPC 2.0 MCP server exposing read-focused Vault, DuckDB SQL, Process DAG, Report, Cluster, and detonation tools (`openware_search_vault`, `openware_get_session_telemetry`, `openware_get_process_tree`, `openware_query_sql`, `openware_get_report`, `openware_get_cluster_status`, `openware_detonate_sample`):

```bash
PYTHONPATH=backend .venv/bin/python -m app.mcp.server
```

---

## Security and Isolation Model

* **Air-Gap Default (`restrict=on`)**: Outbound guest traffic has zero internet routing by default and is redirected cleanly into host Ghost C2, `DnsSink`, and `HttpsMitmProxy` sinks. `network_mode="controlled_egress"` fails closed (`403`) unless `MALVIM_ALLOW_CONTROLLED_EGRESS=1` and the caller authenticates as `admin`.
* **Read-Only Golden Disks (`0444`)**: Base images (`base_linux.qcow2`, `base_ubuntu.qcow2`, `base_win10.qcow2`) stay immutable; each session boots on an ephemeral COW overlay.
* **Public-Only CA Sync**: Only the public `MalVim Root CA` certificate (`guest/ca.crt`) enters guests; CA private keys remain strictly on the host.
* **Disposable Guest Credentials**: Guest build scripts (`guest/make_cidata_iso.py`, `guest/agent_launcher.sh`, `guest/build_ubuntu.sh`) assign a throwaway `malvim` guest root password solely for the loopback-bound (`127.0.0.1:22xx`) ephemeral VM SSH bridge. Similarly, `AKIAIOSFODNN7CANARY` / SSH decoys inside `guest/` and `samples/` are synthetic Honey-Vault traps. Both are excluded in [`.gitguardian.yaml`](.gitguardian.yaml) so secret scanners stay focused on host, backend, frontend, and CI files.
* **Authenticated Streaming &amp; Downloads**: Raw API keys are rejected in URL query strings (`401`); UI authentication relies on an `HttpOnly`, `SameSite=Lax` cookie (`openware_access_token`) and authenticated `fetch()` Blob downloads across Report and Vault views. Detonation, drop, inject, bundle, and cluster uploads stream through bounded chunk readers (`413`), while archive unpacking and artifact serving enforce basename sanitization, tar symlink/tar-bomb rejection, `validate_safe_session_id()`, and `.is_relative_to()` containment.
* **SSRF-Safe Outbound Integrations**: SIEM forwarders and Vault webhooks validate resolved destination IPs via `_validate_url()` (`MALVIM_ALLOW_PRIVATE_SIEM_TARGETS=0` default), disable HTTP redirects (`follow_redirects=False`), log hostnames only, and record `AuditLogger` attribution.

See [SECURITY.md](SECURITY.md) for responsible vulnerability reporting.

---

## Repository Structure

```text
MalVim/
├── backend/
│   ├── app/
│   │   ├── api/            # FastAPI REST & WS routers (/sessions, /intel, /vault, /analysis, /cluster, /system)
│   │   ├── analysis/       # Verdict scoring, Honey-Vault, Evasion Radar, RAT config busters, YARA/Sigma/Suricata
│   │   ├── cli/            # `doctor` diagnostics & headless `malvim` runner
│   │   ├── core/           # Settings, CSPRNG secret bootstrap, RBAC & JWT/cookie auth
│   │   ├── db/             # Thread-safe SQLite ThreatVault & IOC/similarity indexing
│   │   ├── forensics/      # PE Memory Un-Hollower, FLOSS/strings, memory forensic analyzers
│   │   ├── hypervisor/     # QEMU/KVM SessionManager, QMP checkpoints, VirtIO reader, COW overlay lifecycle
│   │   ├── mcp/            # Stdio MCP server for LLM/SOC investigations
│   │   ├── network/        # HttpsMitmProxy, HttpSink, RawC2SinkServer, Tcp/Udp DnsSink, CA manager
│   │   ├── reporting/      # Executive HTML/PDF/JSON reports, STIX 2.1, signed `.openware` bundles
│   │   └── telemetry/      # Normalized event models & DuckDB SQL hunting engine
│   └── tests/              # Comprehensive pytest suite
├── frontend/               # React 19 + TypeScript + Tailwind v4 + noVNC + vendored CyberChef v11.6.0
├── guest/                  # In-guest VirtIO/Netlink/fanotify agent & Alpine/Ubuntu/Windows image builders
├── deploy/                 # Production Dockerfile, docker-compose, systemd unit, and Nginx SSE/WS proxy config
├── docs/                   # Architecture internals, forensic dossiers & UI screenshots
├── samples/                # Safe local test simulation scripts & EICAR artifact
└── scripts/                # `dev.sh`, `malvim` CLI wrapper, and live QEMU + Playwright verification scripts
```

---

## Verification &amp; CI

GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs headless QEMU/SLIRP verification (`CI=true`), `doctor` + `malvim info` smoke checks, the full Pytest suite, `scripts/verify_e2e_detonation.py`, and the TypeScript/Vite frontend production build on every push and PR to `main`:

```bash
# 1. Full backend unit & integration suite
PYTHONPATH=backend .venv/bin/pytest backend/tests -q

# 2. Frontend TypeScript check + Vite production bundle
npm --prefix frontend run build

# 3. Host toolchain & KVM readiness check
PYTHONPATH=backend .venv/bin/python -m app.cli.doctor --json
```

---

## Troubleshooting and FAQ

<details>
<summary><strong>Q: Where do I find the login API key for the Web UI?</strong></summary>

When `MALVIM_AUTH_ENABLED=true` and `MALVIM_ADMIN_API_KEY` / `MALVIM_ANALYST_API_KEY` are not explicitly set in `.env`, MalVim generates cryptographically random credentials (`chmod 0600`) at `~/.malvim/secrets.env` on startup. Read `MALVIM_ADMIN_API_KEY` or `MALVIM_ANALYST_API_KEY` from that file and paste it into the UI **Auth Unlock** modal (which exchanges it for an `HttpOnly` cookie session without persisting keys in `localStorage`).

</details>

<details>
<summary><strong>Q: <code>doctor</code> reports KVM unavailable or permission denied on <code>/dev/kvm</code>.</strong></summary>

Verify hardware virtualization is enabled in BIOS/UEFI and grant your unprivileged user access without running MalVim as root:
```bash
sudo usermod -aG kvm "$USER"
# Log out and back in, then verify:
ls -l /dev/kvm
```
In headless CI environments without `/dev/kvm`, MalVim automatically falls back to QEMU TCG (`qemu64`) software emulation for CI test validation (`CI=true`), though interactive production use requires KVM.

</details>

<details>
<summary><strong>Q: Why does QEMU SLIRP use <code>dns=192.168.100.3</code> while sinks listen on <code>192.168.100.2</code>?</strong></summary>

`libslirp <= 4.7` (such as Ubuntu 24.04) rejects `guestfwd` rules targeting the SLIRP `vnameserver_addr`. Keeping SLIRP's `dns=` IP at `192.168.100.3` allows all synthetic sinks (`80`, `443`, `8888`, `5353`, `4444`, etc.) to bind cleanly on `192.168.100.2` across every Linux distribution, while in-guest `iptables` + `UdpToTcpDnsRelay` route guest DNS queries to the host `DnsSink`.

</details>

---

## Community &amp; License

* [Architecture Internals](docs/ARCHITECTURE.md)
* [Contributing Guide](CONTRIBUTING.md)
* [Security Policy &amp; Responsible Disclosure](SECURITY.md)
* [Code of Conduct](CODE_OF_CONDUCT.md)
* [MIT License](LICENSE) — Clean-room implementation with zero GPL dependencies.
