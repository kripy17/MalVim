# MalVim Project Charter & Direction

## 1. Executive Summary & Aim

**MalVim** (Malware Virtual Machine) is an open-source, interactive malware analysis workbench designed to provide security analysts, incident responders, and detection engineers with an **ANY.RUN-style interactive sandbox experience** on top of an honest, lean, and self-hosted architecture.

While traditional sandbox tools generate static PDF reports after blind executions, MalVim gives the analyst **real-time visual and behavioral control**: watch the sample execute on an interactive desktop, interact with user prompts, click fake dialogs, and watch the process causality DAG and network stream update live in the browser.

---

## 2. Core Goals & Measurable Objectives

1. **Sub-50ms Interactive Desktop**: An in-browser HTML5 VNC viewport allowing seamless mouse, keyboard, and click interaction with zero noticeable input lag.
2. **Sub-2-Second Snapshot Rollback**: Immediate session teardown and instant provisioning of clean virtual machines using KVM copy-on-write (`qcow2`) overlays.
3. **Out-of-Band Telemetry Integrity**: Telemetry transported over virtual hardware serial lines (`virtio-serial`), completely isolated from guest network traffic, ensuring rootkit malware cannot blind the sensor.
4. **Air-Gap First & Safe Network Simulation**: Comprehensive packet capture (`tcpdump` PCAP) and fake internet responders (wildcard DNS, synthetic HTTP/HTTPS sinks) with zero packets escaping to the physical LAN or internet.
5. **Lean, Honest Engineering**:
   - Zero synthetic/fake telemetry presented as real.
   - Clean SQLite WAL schema (no tangled 35-migration history).
   - 100% clean-room MIT licensing.

---

## 3. What MalVim IS vs. What MalVim IS NOT

| Feature Area | MalVim IS | MalVim IS NOT |
| :--- | :--- | :--- |
| **User Experience** | An interactive dual-deck workbench (VNC canvas on left, live DAG on right). | A slow, batch-only PDF generator. |
| **Virtualization** | Real hardware-assisted KVM virtual machines (`/dev/kvm`). | A mock container or chroot jail pretending to be a VM. |
| **Guest OS Focus** | **Linux Interactive Desktop first**, followed by a clean Windows adapter model. | An attempt to write a complex Windows kernel hypervisor from scratch in month one. |
| **Telemetry Channel** | Hardened out-of-band `virtio-serial` UNIX domain socket communication. | In-guest HTTP requests that malware can intercept with `iptables` or proxy settings. |
| **Codebase Health** | Lean, modular, understandable code with clear single responsibilities. | A sprawling maze of AI-generated mock tests, dead migrations, and fake soak baselines. |

---

## 4. Key Architectural Tenets

### Tenet 1: The Principle of Honest Telemetry
If an event is displayed in the UI, it was either extracted by a static parser or emitted by a real system call / network probe inside the guest. No mock findings or synthetic detection stories will ever be hardcoded to fake capability.

### Tenet 2: Clean-Room MIT Licensing Standard
MalVim is MIT-licensed. While we study GPLv3 and EUPL projects (CAPEv2, Cuckoo3, DRAKVUF) as architectural textbooks, we author every line of MalVim code from scratch. We do not import foreign identifiers, classes, or conventions.

### Tenet 3: Disposable, Zero-Mutation Disks
The golden base image (`base_linux.qcow2`) is marked read-only on disk. Every execution session forks a temporary copy-on-write overlay file. When the session finishes, the overlay is deleted. The base image never changes.

### Tenet 4: Single-Responsibility Stages
Features are implemented strictly according to the [Roadmap](ROADMAP.md). No stage is considered complete until it passes concrete, reproducible verification tests using safe, ground-truth binary probes.
