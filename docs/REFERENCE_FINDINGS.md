# MalVim Architecture Reference Findings (Stage 0)

This document provides a clean-room architectural study of the 5 reference projects located in `refs/`. These projects were analyzed as conceptual textbooks to understand low-level mechanisms (hypervisor control, RFB canvas rendering, out-of-band communication, and network simulation).

> **License Compliance Notice**: MalVim is 100% MIT-licensed. No code, class definitions, function signatures, or variable names have been copied or imported from these reference repositories. All MalVim implementations are clean-room software designed specifically for MalVim.

---

## 1. CAPEv2 (`refs/CAPEv2`)

- **License**: GNU General Public License v3 (GPLv3).
- **Core Architecture Role**: High-volume malware sandbox orchestrator.
- **Key Files Analyzed**:
  - `modules/machinery/kvm.py` & `modules/machinery/qemu.py`: Host hypervisor manager.
  - `analyzer/linux/analyzer.py`: In-guest execution coordinator.
  - `lib/cuckoo/core/scheduler.py`: Task lifecycle and queue management.

### Architectural Takeaways for MalVim:
1. **KVM Snapshot Reversion**:
   - In `kvm.py`, CAPEv2 uses `virsh snapshot-revert` or direct QEMU monitor commands (`loadvm <snapshot>`).
   - *MalVim Clean-Room Decision*: Instead of relying on `virsh` daemon overhead or slow in-memory VM state snapshots, MalVim uses lightweight disk-only **copy-on-write overlays** via `qemu-img create -f qcow2 -b base.qcow2 overlay.qcow2`. This allows cold-booting clean VMs in under 2 seconds without hypervisor daemon lockups.
2. **In-Guest Linux Dispatch**:
   - `analyzer/linux/analyzer.py` demonstrates launching the target binary inside an isolated directory, executing auxiliary tracers (`strace`), and collecting resulting logs upon exit.
   - *MalVim Clean-Room Decision*: MalVim improves on this by streaming system call events **live** as they happen via `virtio-serial`, rather than waiting for sample termination.

---

## 2. Cuckoo3 (`refs/cuckoo3`)

- **License**: European Union Public Licence (EUPL v1.2).
- **Core Architecture Role**: Modern async Python 3 rewrite of the classic Cuckoo sandbox by CERT-EE.
- **Key Files Analyzed**:
  - `machineries/cuckoo/machineries/modules/qemu.py`: Modern QEMU process controller.
  - `docs/src/creating/machinery.md`: Async state machine documentation.

### Architectural Takeaways for MalVim:
1. **Async Process Supervisions**:
   - Cuckoo3 manages QEMU subprocesses using modern Python `asyncio` pipelines rather than blocking thread loops.
   - *MalVim Clean-Room Decision*: MalVim’s `backend/app/hypervisor/session_manager.py` will use `asyncio.create_subprocess_exec` to launch, monitor, and terminate QEMU instances cleanly, ensuring the FastAPI event loop is never blocked.
2. **Virtual Network Isolation**:
   - Documents creating per-session network namespaces and Linux bridge associations.
   - *MalVim Clean-Room Decision*: MalVim assigns an isolated Linux bridge (`br_malvim`) with zero physical WAN forwarding.

---

## 3. DRAKVUF Sandbox (`refs/drakvuf-sandbox`)

- **License**: GPLv3 (CERT Polska - NASK PIB).
- **Core Architecture Role**: Hypervisor-level Virtual Machine Introspection (VMI) sandbox.
- **Key Files Analyzed**:
  - `drakrun/cli/runner.py`: Session orchestrator and execution runner.
  - `drakrun/lib/drakvuf.py`: Event collection and crash recovery state machine.

### Architectural Takeaways for MalVim:
1. **Defensive Timeout Guardians**:
   - DRAKVUF demonstrates robust timeout guards to prevent malware from hanging the host (e.g. kernel panics, infinite sleeps, deliberate UI lockups).
   - *MalVim Clean-Room Decision*: MalVim implements a strict countdown timer (default: 120 seconds, extensible by the analyst via `+60s`) monitored by an async supervisor. If the guest freezes or crashes, the hypervisor process is immediately `SIGKILL`ed, the COW overlay is destroyed, and the session completes gracefully.

---

## 4. FakeNet-NG (`refs/flare-fakenet-ng`)

- **License**: Apache License 2.0.
- **Core Architecture Role**: Dynamic network simulation and listener sink engineered by Mandiant.
- **Key Files Analyzed**:
  - `fakenet/fakenet.py`: Master listener engine.
  - `fakenet/listeners/DNSListener.py`: Wildcard DNS resolution.
  - `fakenet/listeners/HTTPListener.py`: Synthetic HTTP/HTTPS response server.

### Architectural Takeaways for MalVim:
1. **Wildcard DNS Interception**:
   - Tricking malware into believing any domain lookup succeeds by responding to every DNS `A` or `AAAA` query with the local gateway IP.
   - *MalVim Clean-Room Decision*: MalVim will incorporate a lightweight Python UDP DNS listener that answers all queries with `192.168.100.1` (the bridge IP) and simultaneously logs the requested domain as an `analysis_event`.
2. **Dynamic SSL/TLS Handshakes**:
   - Responding to encrypted C2 callbacks without crashing the malware’s TLS handshake.
   - *MalVim Clean-Room Decision*: A local HTTPS responder equipped with a wildcard self-signed root authority.

---

## 5. noVNC (`refs/noVNC`)

- **License**: Mozilla Public License 2.0 (MPL 2.0).
- **Core Architecture Role**: HTML5 Canvas Remote Framebuffer (RFB) VNC client.
- **Key Files Analyzed**:
  - `core/rfb.js`: RFB protocol state machine over WebSockets.
  - `core/input/keyboard.js`: Browser keycode translation and shortcut suppression.
  - `core/input/mouse.js`: Canvas relative coordinate mapping.

### Architectural Takeaways for MalVim:
1. **Direct QEMU WebSocket VNC Integration**:
   - QEMU has built-in support for VNC WebSockets via `-vnc 127.0.0.1:<display>,websocket=<ws_port>`.
   - *MalVim Clean-Room Decision*: We do not need a separate `websockify` process for QEMU sessions. QEMU can expose the WebSocket directly to the React frontend!
2. **Input Capture & Shortcut Handling**:
   - `core/input/keyboard.js` shows how to prevent browser default behaviors for critical OS keys (such as `Tab`, `Alt`, `Ctrl`, and the `Windows/Super` key) so the analyst can interact with the guest desktop naturally.
   - *MalVim Clean-Room Decision*: MalVim’s React VNC wrapper will trap keydown events when the canvas has focus, passing raw keysyms directly into the RFB stream.

---

## 6. ANY.RUN (`refs/anyrun`)

- **License / Source**: Proprietary SaaS sandbox analyzed via public API documentation (`api.any.run`), public JSON report schemas, and behavioral UI analysis.
- **Core Architecture Role**: Pioneer of the interactive Dual-Deck malware analysis paradigm.
- **Key Schemas Analyzed**:
  - `task`: Execution lifecycle, metadata, OS environment, and composite threat verdict.
  - `analysis.processes`: Hierarchical process tree tracking `pid`, `ppid`, `cmdline`, file mutations, and MITRE ATT&CK techniques.
  - `analysis.network`: Granular telemetry for socket `connections`, wildcard `dns` queries, `http` request/response pairs, and `suricata` IDS alert signatures.
  - `iocs`: Structured indicators extracted from dropped files, memory, and C2 beacons.

### Architectural Takeaways for MalVim:
1. **Dual-Deck Analyst Cockpit**:
   - Side-by-side integration of real-time interactive remote desktop (noVNC) and a live process causality graph.
   - *MalVim Clean-Room Decision*: Built into MalVim's Stage 1 frontend layout (`VncDeck` on the left, `CausalityDeck` on the right).
2. **PID-Centric Causality Attribution**:
   - Every file write, network socket, and DNS query is tagged with the initiating PID and PPID. Selecting a process node filters all downstream telemetry to that specific lineage.
   - *MalVim Clean-Room Decision*: MalVim's `GuestEvent` schema (`backend/app/telemetry/models.py`) explicitly mandates `ActorInfo(pid, ppid, exe, cmdline)` on every event, enabling zero-latency filtering across all timeline, network, and ATT&CK views.
3. **Time-Extended Interactive Detonation**:
   - Malware often delays payload execution or waits for human mouse clicks. Interactive extensions (`+60s`) let analysts bypass sandbox evasion tricks.
   - *MalVim Clean-Room Decision*: Built into MalVim's session controller (`extend_session` API) and countdown guardian.
