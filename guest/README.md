# MalVim Guest VM Base Image & In-Guest Sensor

This directory contains the in-guest agent and reproducible tooling for generating MalVim's disposable Linux guest virtual machine images.

---

## 1. Directory Structure

```
guest/
├── agent.py               # Lightweight, zero-dependency in-guest Python sensor daemon
├── build_image.sh         # Automated image provisioning script
├── images/
│   └── base_linux.qcow2   # Read-only golden base image (strictly unmutated)
└── README.md              # This documentation
```

---

## 2. In-Guest Sensor Agent (`agent.py`)

The agent is designed to run in guest userspace and communicate exclusively through an out-of-band VirtIO serial port:
- **Device Node**: `/dev/virtio-ports/malvim.agent`
- **Fallback**: `--socket <path>` (for testing via UNIX domain socket) or `--stdout` (for container / debug mode).
- **Format**: Newline-delimited JSON (NDJSON) flushed after every event.

### Monitored Capabilities:
1. **System Handshake**: Emits hardware, OS release, and boot timestamp upon launch (`action: "ready"`).
2. **Process Lifecycle**: Tracks process execution (`execve`), forks, and exits via `/proc` polling or netlink connector (`cn_proc`).
3. **Filesystem Activity**: Monitors volatile directories (`/tmp`, `/dev/shm`, `/var/tmp`) for dropped executables, payload writes, and self-deletion (`unlink`).
4. **Automated Detonation**: Checks for target sample at `/tmp/sample.elf`, applies `chmod +x`, and spawns execution while binding telemetry to the sample root PID.

---

## 3. Provisioning the Golden Base Image

```bash
# 1. Generate empty sparse qcow2 disk:
./guest/build_image.sh

# 2. Complete setup and install OpenRC or systemd agent service.
# 3. Mark image read-only:
chmod 0444 guest/images/base_linux.qcow2
```
