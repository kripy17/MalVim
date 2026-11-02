# MalVim — Interactive Malware Analysis Workbench

**MalVim** (Malware Virtual Machine) is an offline-first, interactive, open-source dynamic malware analysis workbench. Inspired by the interactive user experience of ANY.RUN, MalVim allows malware analysts and incident responders to safely execute suspicious binaries inside disposable, isolated KVM virtual machines, interact with the guest desktop live in their browser, and observe real-time process causality DAGs and network telemetry.

---

## Key Capabilities

- **Interactive In-Browser Desktop (Dual-Deck)**: Real-time HTML5 VNC viewport alongside a live-updating process causality graph, socket timeline, and ATT&CK matrix detections.
- **Sub-Second Snapshot Rollback**: Backed by QEMU/KVM copy-on-write (`qcow2`) overlays. Each analysis session boots instantly from a pristine golden image and discards all mutations upon termination.
- **Out-of-Band VirtIO Telemetry**: Guest execution telemetry is transmitted over a dedicated `virtio-serial` channel directly to host UNIX sockets—preventing malware from intercepting or suppressing logging over the network.
- **Air-Gapped Network Simulation**: Isolated Linux bridge with synthetic DNS resolution, dynamic SSL/HTTP responders, and automated full-packet capture (`tcpdump` PCAP).
- **Embedded RAT Decoders**: Zero-touch static extraction and decryption for high-profile malware families (Remcos RAT, AsyncRAT, RedLine Stealer, Cobalt Strike).

---

## Architecture Overview

```
Browser (React 19)
   │  SSE: Live process DAG & events      noVNC: Interactive Desktop
   ▼                                          ▲
Backend (FastAPI) ─── analysis_events ◄──── In-Guest Agent (virtio-serial)
   │                                          │  Captures: process / file / network
   ▼                                          │  Out-of-band: zero network tampering
Hypervisor Controller (QEMU / KVM)            │
   COW Snapshot Revert → Boot → Detonate → Stream → Terminate → Discard
   │
Isolated Virtual Bridge ─── Fake DNS/HTTP Services ─── Full PCAP Capture
```

Detailed architectural blueprints, state machines, and protocol schemas are documented in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Project Roadmap

- **Stage 1**: Dual-Deck Analyst Cockpit (React 19 + noVNC + live process DAG layout).
- **Stage 2**: Hypervisor Session Controller (QEMU/KVM + COW snapshot rollback engine).
- **Stage 3**: In-Guest Telemetry Tap (VirtIO serial channel + host socket reader).
- **Stage 4**: Isolated Network Simulation (bridge setup + synthetic DNS/HTTP + tcpdump).
- **Stage 5**: Static Decoders & Forensic Report Export.
- **Stage 6**: Windows Analysis Engine (CAPEv2 adapter model).

Full milestone details are tracked in [`docs/ROADMAP.md`](docs/ROADMAP.md).

---

## Author & Maintainer

- **Krish Patel** ([@kripy17](https://github.com/kripy17)) — Sole Author, Architect & Maintainer

---

## License

MalVim is open-source software licensed under the [MIT License](LICENSE).
