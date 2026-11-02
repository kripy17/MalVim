# MalVim Architecture Specification

**MalVim** (Malware Virtual Machine) is an offline-first, interactive, open-source dynamic malware analysis workbench. Inspired by the interactive workflow of ANY.RUN, MalVim allows security analysts to execute suspicious binaries inside disposable, isolated virtual environments, observe and control execution live through a browser-based dual deck, and analyze resulting behavior in real time.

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
│  │    [Real-time Desktop Interaction]  │  │  │   └─ [T+1.2s] Fork: /bin/bash (1043) │  │
│  │    Analyst clicks, types, triggers  │  │  ├──────────────────────────────────────┤  │
│  │                                     │  │  │ MITRE ATT&CK: T1059.004, T1105       │  │
│  │                                     │  │  │ Verdict: MALICIOUS (Confidence 95%)  │  │
│  └─────────────────────────────────────┘  │  └──────────────────────────────────────┘  │
│  Controls: [+60s] [Snapshot] [Reboot]     │  Tabs: [Process Tree] [Network] [Files]    │
└───────────────────────────────────────────┴────────────────────────────────────────────┘
```

---

## 2. The Four Architectural Pillars

```mermaid
flowchart TD
    subgraph Browser["Analyst Browser (React 19)"]
        UI_Left["Left Deck: noVNC Canvas\n(Mouse / Keyboard RFB)"]
        UI_Right["Right Deck: Live DAG & Events\n(SSE / WebSocket Feeds)"]
    end

    subgraph Host["MalVim Host Platform (FastAPI + Linux KVM)"]
        API["FastAPI REST & WebSocket Gateway"]
        Orchestrator["Hypervisor Controller\n(QEMU/KVM Session Manager)"]
        SocketReader["VirtIO Serial Demuxer\n(UNIX Domain Sockets)"]
        NetSim["Safe Network Simulator\n(Fake DNS / HTTP + tcpdump)"]
        EventEngine["Behavioral Analysis Engine\n(Syscall & MITRE Correlator)"]
    end

    subgraph Guest["Disposable Guest VM (Linux / Windows)"]
        GuestDesktop["X11 / Wayland Desktop\n(QEMU VNC Server)"]
        TargetBinary["Target Malware Binary"]
        GuestAgent["In-Guest Monitor Agent\n(Auditd / Sysmon / eBPF)"]
    end

    UI_Left <-->|"WebSocket :6080 (VNC)"| GuestDesktop
    UI_Right <-->|"SSE /ws/events"| API
    API --> Orchestrator
    Orchestrator -->|"qemu-img COW fork"| Guest
    GuestAgent -->|"virtio-serial (out-of-band)"| SocketReader
    SocketReader --> EventEngine
    EventEngine --> API
    Guest -->|"Isolated Virtual Bridge"| NetSim
```

### Pillar 1: In-Browser Interactive Display
- **Protocol**: Raw RFB (Remote Framebuffer) over WebSockets.
- **Rendering**: HTML5 Canvas rendering via `noVNC`.
- **Latency Target**: Sub-50ms local loopback latency.
- **Input Forwarding**: Full keyboard and mouse capture with browser shortcut suppression (Ctrl, Alt, Win keys).

### Pillar 2: Fast Copy-on-Write (COW) Hypervisor Manager
- **Engine**: Native Linux QEMU / KVM (`/dev/kvm`).
- **Instant Rollback**: The base golden image (`base_linux.qcow2`) is strictly read-only.
- Every session allocates a temporary COW overlay:
  ```bash
  qemu-img create -f qcow2 -b /images/base_linux.qcow2 -F qcow2 /tmp/sessions/{id}/overlay.qcow2
  ```
- Instant startup (< 2 seconds) and zero risk of cross-session contamination. On session termination, the overlay file is unlinked.

### Pillar 3: Out-of-Band VirtIO Telemetry Channel
- **Threat Mitigation**: If telemetry travels over standard TCP/IP network interfaces inside the VM, rootkit malware can drop, inspect, or modify packets.
- **VirtIO Serial**: Communication between guest and host operates exclusively through an out-of-band `virtio-serial` port (`/dev/virtio-ports/malvim.agent` on Linux, `\\.\Global\malvim.agent` on Windows).
- The host listens on a local UNIX domain socket (`/tmp/sessions/{id}/agent.sock`), receiving line-delimited JSON events without network dependencies.

### Pillar 4: Simulated Air-Gapped Network & Packet Capture
- **Bridge Containment**: The guest VM network interface connects to an isolated Linux bridge (`br_malvim`) with no default route to the physical LAN or Internet.
- **Fake Services**:
  - **Wildcard DNS**: Answers all domain lookups with the local gateway IP.
  - **Dynamic SSL/HTTP Sink**: Responds to HTTP/HTTPS requests with synthetic 200 OK responses and dynamically generated certificates.
- **Full PCAP Recording**: A host-side `tcpdump` process captures all bridge frames into a per-session `.pcap` file.

---

## 3. Session Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> Queued: User uploads binary & requests environment
    Queued --> Initializing: Allocate session ID & port bindings
    Initializing --> Spawning: Create qcow2 COW overlay from base image
    Spawning --> Running: Boot QEMU with KVM, virtio-serial & VNC
    Running --> Interacting: VNC connected, malware executed, events streaming
    Interacting --> Extending: User clicks [+60s] to extend countdown
    Interacting --> Terminating: Timer expires OR user clicks [Stop]
    Terminating --> PostProcessing: Flush PCAP, generate final DAG & artifacts
    PostProcessing --> Completed: Overlay unlinked, session archived
    Completed --> [*]
```

---

## 4. Guest-to-Host Event Schema

Events received across the VirtIO serial channel follow MalVim's native event protocol:

```json
{
  "session_id": "sess_8f91a2bc",
  "timestamp_ns": 1730542800123456789,
  "category": "process",
  "action": "create",
  "actor": {
    "pid": 1042,
    "ppid": 1001,
    "exe": "/bin/bash",
    "cmdline": "bash -c 'chmod +x /tmp/drop && /tmp/drop'"
  },
  "target": {
    "type": "file",
    "path": "/tmp/drop",
    "details": { "mode": "0755" }
  },
  "tags": ["T1059.004", "T1222.002"]
}
```

---

## 5. Security & Containment Boundary

1. **Hardware Virtualization Boundary**: The primary containment line is the KVM hypervisor boundary (`VT-x`). Malicious code cannot compromise the host from guest user/kernel space without an unpatched QEMU hypervisor escape.
2. **Dropping Host Privileges**: The QEMU process executes as an unprivileged dedicated service account (`malvim`), restricting file system access to `/tmp/sessions/{id}/`.
3. **Loopback-Only Control Planes**: VNC WebSockets, VirtIO sockets, and REST endpoints bind exclusively to `127.0.0.1`.
4. **Clean-Room License Standard**: MalVim is 100% MIT-licensed. Reference projects (CAPEv2, Cuckoo3, etc.) are studied conceptually; no foreign code or identifiers are imported.
