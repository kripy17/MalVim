# MalVim Architecture Specification

**MalVim** (Malware Virtual Machine) is an offline-first, interactive, open-source dynamic malware analysis workbench. Inspired by the interactive workflow of ANY.RUN, MalVim allows security analysts to execute suspicious binaries and phishing URLs inside disposable, isolated virtual environments, observe and control execution live through a browser-based dual deck or headless CLI, and analyze resulting behavior in real time.

---

## 1. System Overview & The Dual-Deck Concept

MalVim replaces traditional static report generators with an interactive operational workbench:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 MALVIM ANALYST COCKPIT                                 │
├───────────────────────────────────────────┬────────────────────────────────────────────┤
│         LEFT DECK: INTERACTIVE VM         │         RIGHT DECK: LIVE CAUSALITY         │
│  ┌─────────────────────────────────────┐  │  ┌──────────────────────────────────────┐  │
│  │                                     │  │  │ [T+0.0s] Process Launch: sample.elf  │  │
│  │         HTML5 noVNC / Canvas        │  │  │ └─ PID 1042 (sha256: e3b0c44...)     │  │
│  │      Sub-50ms latency RFB-over-WS   │  │  │   ├─ [T+0.4s] File Write: /tmp/.drop │  │
│  │                                     │  │  │   ├─ [T+0.9s] DNS: evil-c2.test      │  │
│  │    [Real-time Desktop Interaction]  │  │  │   ├─ [T+1.2s] 🚨 IDS: ET MALWARE C2  │  │
│  │    Analyst clicks, types, triggers  │  │  │   └─ [T+1.4s] Fork: /bin/sh (1043)   │  │
│  │                                     │  │  ├──────────────────────────────────────┤  │
│  │    In-Flight: [Kill] [Dump Strings] │  │  │ MITRE ATT&CK: T1059.004, T1071.001   │  │
│  │    Controls:  [Inject File] [+60s]  │  │  │ Verdict: MALICIOUS (Confidence 95%)  │  │
│  └─────────────────────────────────────┘  │  └──────────────────────────────────────┘  │
│  Fast-Forward: [⏩ Skip Sleep (60s)]      │  Tabs: [Process Tree] [Events] [Sinks]     │
│  Anti-Cloak: Dell OptiPlex SMBIOS / KVM   │        [ATT&CK Matrix] [IOCs & Artifacts]  │
└───────────────────────────────────────────┴────────────────────────────────────────────┘
```

---

## 2. The Core Architectural Pillars

```mermaid
flowchart TD
    subgraph Browser["Analyst Browser (React 19 + TypeScript)"]
        UI_Left["Left Deck: noVNC Canvas\n(Mouse / Keyboard RFB, Drag & Drop File Injection)"]
        UI_Right["Right Deck: Live DAG & Behavioral Tabs\n(Process Tree, Events, Network Sinks, ATT&CK, IOCs)"]
    end

    subgraph Host["MalVim Host Platform (FastAPI + Linux KVM)"]
        API["FastAPI REST & WebSocket Gateway\n(/api/v1/sessions)"]
        Orchestrator["Hypervisor Controller\n(QEMU/KVM Session Manager)"]
        SocketReader["VirtIO Serial Demuxer\n(UNIX Domain Sockets)"]
        NetSim["Safe Network Simulator\n(Fake DNS 192.168.100.2, Dynamic HTTP/HTTPS Sinks)"]
        IDS["Suricata-Style Network IDS\n(15+ Emerging Threats Rules, <0.1ms Match)"]
        Correlator["Behavioral Correlation Engine\n(Process DAG, MITRE ATT&CK, Static RAT Decoders)"]
        Reporter["Forensic Report & STIX 2.1 Engine\n(Standalone Zero-CDN HTML, PCAP, JSON)"]
    end

    subgraph Guest["Disposable Guest VM (Linux Alpine / Ubuntu / Windows 10/11)"]
        GuestDesktop["X11 / Wayland Desktop\n(QEMU VNC Server)"]
        TargetBinary["Target Malware Binary / URL Launcher"]
        GuestAgent["In-Guest Monitor Agent\n(Auditd / Syscall Monitor / inotify / /proc scanner)"]
    end

    UI_Left <-->|"WebSocket :6080 (VNC)"| GuestDesktop
    UI_Right <-->|"SSE /api/v1/sessions/{id}/stream"| API
    API --> Orchestrator
    Orchestrator -->|"qemu-img fast COW overlay (<100ms)"| Guest
    GuestAgent -->|"virtio-serial (out-of-band)"| SocketReader
    SocketReader --> Correlator
    Correlator --> API
    Guest -->|"Isolated Virtual Bridge"| NetSim
    NetSim --> IDS
    IDS --> Correlator
    Correlator --> Reporter
```

### Pillar 1: In-Browser Interactive Display
* **Protocol**: Raw RFB (Remote Framebuffer) over WebSockets using HTML5 Canvas.
* **Latency**: Sub-50ms local loopback latency.
* **Input Forwarding**: Full keyboard and mouse capture with browser shortcut suppression (Ctrl, Alt, Win keys).
* **Live Desktop Keyframes**: Automated screendump keyframe engine recording snapshots on sample launch, network trigger, and finish.

### Pillar 2: Fast Copy-on-Write (COW) Hypervisor Manager
* **Engine**: Native Linux QEMU / KVM (`/dev/kvm`).
* **Rootless Operation**: Executes entirely in unprivileged userspace. Zero sudoers requirements.
* **Sub-Second Fast-Branch Snapshots**: Golden base images (`base_linux.qcow2`, `base_win10.qcow2`) are strictly read-only (`chmod 0444`). Each session provisions an ephemeral qcow2 COW overlay:
  ```bash
  qemu-img create -f qcow2 -b /images/base_linux.qcow2 -F qcow2 /tmp/sessions/{id}/overlay.qcow2
  ```
* Overlay creation completes in $< 100\text{ms}$. Upon session termination, the overlay file is securely unlinked.

### Pillar 3: Out-of-Band VirtIO Telemetry Channel
* **Threat Model**: Malware running with root/SYSTEM privileges inside the guest often hooks `libpcap`, tampers with network firewalls, or silences local socket loggers.
* **VirtIO Serial Tap**: Communication operates exclusively through an out-of-band VirtIO serial port (`/dev/virtio-ports/malvim.agent` on Linux, `\\.\Global\malvim.agent` on Windows).
* The host listens on a local UNIX domain socket (`/tmp/sessions/{id}/agent.sock`), streaming line-delimited JSON events with zero TCP/IP dependencies.

### Pillar 4: Air-Gapped Network Simulation & Suricata IDS
* **Bridge Containment**: Guest VM connects to an isolated bridge (`192.168.100.1`) with zero physical Internet routes.
* **Synthetic Sinks**:
  * Wildcard DNS Sink (`192.168.100.2`): Resolves queries and records domain requests.
  * HTTP/HTTPS Sink (`192.168.100.2:8080`): Intercepts C2 gates and exfiltration attempts.
* **Embedded Suricata-Style IDS**: Evaluates every flow against ~15 high-fidelity Emerging Threats rules (Stratum cryptomining, stealer checkins, Cobalt Strike beacons, cleartext credentials) in $< 0.1\text{ms}$ per flow.
* **Full-Packet Capture**: Automated host-side `.pcap` capture stream.

### Pillar 5: Dual Detonation Modes (Binary vs URL & Phishing)
* **Binary Detonation**: Directly executes `.elf`, `.exe`, `.sh`, `.bin` binaries.
* **URL & Phishing Detonation**:
  * Analyst submits target URL (`http://evil-portal.com/login`).
  * Backend generates automated guest harness (`url_launcher.sh`) with cURL header trace (`-sL -D /tmp/http_headers.txt`).
  * Inotify captures landing page DOM: checks for `<input type="password">`, external form actions, and brand impersonation.
  * Attributes MITRE `T1566.002` (Spearphishing Link) and `T1056.003` (Credential Harvester).
  * Automatically stages any secondary downloaded binary payload for in-flight static scanning.

### Pillar 6: In-Flight Process Controls & Memory Dumper
* **SIGKILL over VirtIO**: Analyst clicks a process in the causality DAG and dispatches an instant kill signal.
* **Memory String Dumper**: Directly dumps mapped heap/stack segments from `/proc/<pid>/mem` and extracts printable ASCII/UTF-16 strings on the fly.
* **Auxiliary File Injector**: Transmits base64-encoded binary tools over the serial socket directly into `/tmp/` with `chmod +x`.

### Pillar 7: Anti-Sandbox Cloaking & Evasion Mitigation
* **SMBIOS Emulation**: Masks default QEMU/SeaBIOS strings with authentic Dell OptiPlex 7090 hardware tables:
  ```bash
  -smbios type=0,vendor="American Megatrends Inc.",version="F.20",date="06/15/2022"
  -smbios type=1,manufacturer="Dell Inc.",product="OptiPlex 7090",version="1.0"
  ```
* **Hypervisor Flag Cloaking**: Uses `-cpu host,kvm=off` to mask hypervisor CPUID bits.
* **Fast-Forward Engine**: Sends `SIGKILL` to active `sleep` processes and advances guest system clock by 60s to neutralize long delay evasions.

### Pillar 8: IOC Aggregator & Forensic Reporting
* **Real-time IOCs**: Dissects network sinks and dropped artifacts into structured network and file IOCs.
* **Export Standards**: Standalone zero-CDN HTML forensic reports, raw Wireshark PCAPs, STIX 2.1 Threat Intel bundles, and JSON telemetry trees.

---

## 3. Session Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> Queued: Analyst uploads sample or submits URL
    Queued --> Initializing: Port allocation & session directory creation
    Initializing --> Spawning: Generate fast qcow2 COW overlay (<100ms)
    Spawning --> Running: QEMU boots with KVM, VirtIO serial & VNC
    Running --> Interacting: In-guest agent handshakes, sample staged & executed
    Interacting --> Extending: Analyst clicks [+60s] or fast-forwards
    Interacting --> Terminating: Countdown timer expires OR analyst clicks Terminate
    Terminating --> PostProcessing: Flush PCAP, compute ATT&CK score, compile HTML & STIX
    PostProcessing --> Completed: COW overlay unlinked, artifacts persisted
    Completed --> [*]
```

---

## 4. Headless CLI Detonator (`malvim-cli`)

For enterprise SOAR, SIEM, and CI/CD pipelines, MalVim executes headlessly without a browser:

```bash
# Headless Execution Syntax
malvim detonate <sample_or_url> [options]

# Example:
./scripts/malvim detonate malware_sample.elf \
    --os linux_alpine \
    --timeout 30 \
    --report ./report.html \
    --pcap ./traffic.pcap \
    --stix ./iocs.stix2.json \
    --json ./telemetry.json
```

---

## 5. Clean-Room MIT Licensing Standard

MalVim is developed 100% clean-room under the permissive **MIT License**. It imports zero GPL code or proprietary artifacts from legacy sandboxes.
