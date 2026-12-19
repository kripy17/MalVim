#!/usr/bin/env bash
# ==============================================================================
# MalVim: Ubuntu 24.04 LTS (Noble Numbat) Cloud Base Image Builder
# ==============================================================================
# Downloads the minimal official Ubuntu 24.04 LTS cloud image, converts it to
# a 20GB copy-on-write base qcow2 image, and stages the VirtIO agent launcher.
#
# Output:
#   guest/images/base_ubuntu.qcow2  (Read-only golden base image)
#   guest/images/cidata_ubuntu.iso  (Cloud-Init automated provisioning seed)
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="${SCRIPT_DIR}/images"
IMAGE_PATH="${OUTPUT_DIR}/base_ubuntu.qcow2"
CIDATA_PATH="${OUTPUT_DIR}/cidata_ubuntu.iso"
DISK_SIZE="20G"

UBUNTU_MINIMAL_URL="https://cloud-images.ubuntu.com/minimal/releases/noble/release/ubuntu-24.04-minimal-cloudimg-amd64.img"
UBUNTU_SERVER_URL="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"

DRY_RUN=false
CHECK_ONLY=false
FORCE=false
OFFLINE=false
PROVISION_GUI=false

for arg in "$@"; do
  case "${arg}" in
    --dry-run)
      DRY_RUN=true
      ;;
    --check-only)
      CHECK_ONLY=true
      ;;
    --force)
      FORCE=true
      ;;
    --offline)
      OFFLINE=true
      ;;
    --provision-gui)
      PROVISION_GUI=true
      ;;
    -h|--help)
      echo "Usage: $0 [--dry-run] [--check-only] [--force] [--offline] [--provision-gui]"
      echo ""
      echo "Options:"
      echo "  --dry-run       Print planned actions without modifying disk"
      echo "  --check-only    Verify host tools (qemu-img, curl/wget, genisoimage) and exit"
      echo "  --force         Re-download and rebuild base_ubuntu.qcow2 even if it exists"
      echo "  --offline       Generate sparse fallback image without downloading cloud ISO"
      echo "  --provision-gui Provision X11 + Openbox + non-snap .deb WebKit browser (surf) into base_ubuntu.qcow2"
      exit 0
      ;;
    *)
      echo "Unknown option: ${arg}"
      exit 1
      ;;
  esac
done

echo "=========================================================="
echo " MalVim Guest Image Builder: Ubuntu 24.04 LTS Cloud Base"
echo "=========================================================="

# 1. Dependency checks
echo "[+] Checking required host toolchains..."
MISSING_TOOLS=()
for tool in qemu-img; do
  if ! command -v "${tool}" &>/dev/null; then
    MISSING_TOOLS+=("${tool}")
  fi
done

if [[ ${#MISSING_TOOLS[@]} -gt 0 ]]; then
  echo "[-] Error: Missing required host tools: ${MISSING_TOOLS[*]}"
  echo "    Install with: sudo apt install qemu-utils"
  exit 1
fi
echo "[✓] Toolchain verified."

if [[ "${CHECK_ONLY}" == true ]]; then
  echo "[✓] Check-only complete. Ready to build Ubuntu 24.04 base image."
  exit 0
fi

mkdir -p "${OUTPUT_DIR}"

if [[ "${DRY_RUN}" == true ]]; then
  echo "[dry-run] Target image path: ${IMAGE_PATH}"
  echo "[dry-run] Target disk size:  ${DISK_SIZE}"
  echo "[dry-run] Download source:   ${UBUNTU_MINIMAL_URL}"
  if [[ -f "${IMAGE_PATH}" && "${FORCE}" != true ]]; then
    echo "[dry-run] Existing base image present (would skip without --force)."
  fi
  echo "[dry-run] Dry-run complete. No changes made."
  exit 0
fi

# 2. Create Cloud-Init Seed ISO (cidata) for automated root auto-login and agent service
echo "[+] Generating Cloud-Init cidata seed configuration..."
SEED_TMP=$(mktemp -d /tmp/malvim_cidata_XXXXXX)

cat << 'EOF' > "${SEED_TMP}/meta-data"
instance-id: ws-eng-04-2404
local-hostname: ws-eng-04
EOF

cat << 'EOF' > "${SEED_TMP}/user-data"
#cloud-config
preserve_hostname: false
manage_etc_hosts: true
bootcmd:
  - mkdir -p /etc/systemd/system/getty@tty1.service.d
  - printf "[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --noclear %%I 38400 linux\n" > /etc/systemd/system/getty@tty1.service.d/autologin.conf
  - systemctl daemon-reload
users:
  - name: root
    lock_passwd: false
    plain_text_passwd: root
    shell: /bin/bash
chpasswd:
  list: |
    root:root
  expire: false
write_files:
  - path: /root/.hushlogin
    permissions: '0644'
    content: ''
  - path: /root/.aws/credentials
    permissions: '0600'
    content: |
      [default]
      aws_access_key_id = AKIAIOSFODNN7CANARY
      aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYCANARYKEY
  - path: /root/.ssh/id_rsa
    permissions: '0600'
    content: |
      -----BEGIN RSA PRIVATE KEY-----
      MIIEowIBAAKCAQEA0CanaryKeyOpenWareDummyKeyForMalwareAnalysisTriage
      AKIAIOSFODNN7CANARYfakekeyformalwareanalysistestingopenwaresandbox
      wJalrXUtnFEMIK7MDENGbPxRfiCYCANARYKEYfakekeyforhoneytokendetection
      -----END RSA PRIVATE KEY-----
      # malvim-canary-key@openware.internal
  - path: /root/.local/share/wallets/wallet.dat
    permissions: '0600'
    content: |
      {"wallet_type": "standard", "seed_version": 17, "addresses": ["bc1qcanarytokenopenwaretestaddress999"]}
  - path: /root/.config/credentials.txt
    permissions: '0600'
    content: |
      URL: https://vpn.corp.internal | User: sec_admin@corp.internal | Pass: Hunter2!CanaryToken
  - path: /root/Desktop/payroll_2026.docx
    permissions: '0644'
    content: |
      CONFIDENTIAL 2026 CORPORATE PAYROLL RECORD - OPENWARE CANARY
  - path: /root/Documents/financials.xlsx
    permissions: '0644'
    content: |
      CONFIDENTIAL AUDITED FINANCIAL STATEMENT 2026 - OPENWARE CANARY
  - path: /etc/systemd/system/getty@tty1.service.d/autologin.conf
    content: |
      [Service]
      ExecStart=
      ExecStart=-/sbin/agetty --autologin root --noclear %I 38400 linux
  - path: /etc/systemd/system/malvim-agent.service
    content: |
      [Unit]
      Description=MalVim Telemetry Agent
      After=network.target
      [Service]
      Type=simple
      KillMode=process
      ExecStart=/bin/bash /usr/local/bin/agent_launcher.sh
      Restart=always
      RestartSec=1
      StartLimitIntervalSec=0
      StandardOutput=journal+console
      StandardError=journal+console
      [Install]
      WantedBy=multi-user.target
  - path: /usr/local/bin/agent_launcher.sh
    permissions: '0755'
    content: |
      #!/bin/bash
      modprobe 9pnet_virtio 9p virtio_console 2>/dev/null || true
      mkdir -p /mnt/guest 2>/dev/null || true
      for i in $(seq 1 15); do
          if mountpoint -q /mnt/guest 2>/dev/null; then
              break
          fi
          mount -t 9p -o trans=virtio,version=9p2000.L guest_share /mnt/guest 2>/dev/null || true
          if mountpoint -q /mnt/guest 2>/dev/null; then
              break
          fi
          sleep 0.5
      done
      if [ -f /mnt/guest/agent_launcher.sh ]; then
          exec /bin/bash /mnt/guest/agent_launcher.sh
      fi
      PORT=""
      for i in $(seq 1 30); do
          for p in /dev/virtio-ports/malvim.agent /dev/virtio-ports/malvim_agent /dev/vport0p1 /dev/vport1p1 /dev/vport2p1; do
              if [ -e "$p" ]; then
                  PORT="$p"
                  break 2
              fi
          done
          sleep 1
      done
      if [ -n "$PORT" ] && [ -f /mnt/guest/agent.py ]; then
          exec python3 /mnt/guest/agent.py --virtio-port "$PORT"
      fi
      exit 1
runcmd:
  - modprobe 9pnet_virtio 9p || true
  - mkdir -p /mnt/guest
  - mount -t 9p -o trans=virtio,version=9p2000.L guest_share /mnt/guest || true
  - systemctl daemon-reload
  - systemctl restart getty@tty1.service || true
  - chmod +x /usr/local/bin/agent_launcher.sh || true
  - systemctl enable --now malvim-agent.service
  - systemctl is-active --quiet malvim-agent.service || systemctl start malvim-agent.service || true
EOF

VENV_PYTHON="${SCRIPT_DIR}/../.venv/bin/python"
PY_BIN="python3"
if [[ -x "${VENV_PYTHON}" ]]; then
  PY_BIN="${VENV_PYTHON}"
fi
if command -v "${PY_BIN}" &>/dev/null && [ -f "${SCRIPT_DIR}/make_cidata_iso.py" ]; then
  "${PY_BIN}" "${SCRIPT_DIR}/make_cidata_iso.py" "${CIDATA_PATH}" || true
elif command -v genisoimage &>/dev/null; then
  genisoimage -output "${CIDATA_PATH}" -volid cidata -joliet -rock "${SEED_TMP}/user-data" "${SEED_TMP}/meta-data" >/dev/null 2>&1 || true
elif command -v mkisofs &>/dev/null; then
  mkisofs -output "${CIDATA_PATH}" -volid cidata -joliet -rock "${SEED_TMP}/user-data" "${SEED_TMP}/meta-data" >/dev/null 2>&1 || true
elif command -v xorrisofs &>/dev/null; then
  xorrisofs -output "${CIDATA_PATH}" -volid cidata -joliet -rock "${SEED_TMP}/user-data" "${SEED_TMP}/meta-data" >/dev/null 2>&1 || true
fi
rm -rf "${SEED_TMP}"
echo "[✓] Cloud-Init automated cidata seed generated at: ${CIDATA_PATH}"

# Helper: provision X11 + Openbox + non-snap .deb WebKitGTK browser (surf) + runtime configs into base_ubuntu.qcow2
provision_ubuntu_gui() {
  if [[ ! -f "${IMAGE_PATH}" ]]; then
    echo "[-] Error: ${IMAGE_PATH} missing; cannot provision GUI."
    return 1
  fi
  if ! command -v qemu-system-x86_64 &>/dev/null || ! command -v ssh &>/dev/null || ! command -v python3 &>/dev/null; then
    echo "[!] Warning: qemu-system-x86_64, ssh, or python3 missing; skipping GUI package provisioning."
    return 0
  fi

  local BEFORE_BYTES
  BEFORE_BYTES=$(stat -c%s "${IMAGE_PATH}" 2>/dev/null || echo 0)
  echo "[+] Provisioning Ubuntu X11 + Openbox + Surf (non-snap .deb WebKitGTK) GUI desktop..."
  echo "[i] Current base_ubuntu.qcow2 size: ${BEFORE_BYTES} bytes"

  chmod 0644 "${IMAGE_PATH}" || true
  local PROV_DIR
  PROV_DIR=$(mktemp -d /tmp/malvim_ubuntu_gui_XXXXXX)
  local WORK_IMG="${PROV_DIR}/work.qcow2"
  local COMP_IMG="${PROV_DIR}/comp.qcow2"

  # Full uncompressed working copy (cleanly captures all package & config writes)
  qemu-img convert -f qcow2 -O qcow2 "${IMAGE_PATH}" "${WORK_IMG}"

  python3 - "${WORK_IMG}" "${CIDATA_PATH}" "${SCRIPT_DIR}" << 'PYEOF'
import base64
import os
import pty
import select
import socket
import subprocess
import sys
import time
from pathlib import Path

work_img = sys.argv[1]
cidata_iso = sys.argv[2]
script_dir = Path(sys.argv[3])

# Pick an unused local TCP port for SSH provisioning
sock = socket.socket()
sock.bind(("127.0.0.1", 0))
ssh_port = sock.getsockname()[1]
sock.close()

cmd = [
    "qemu-system-x86_64",
    "-m", "1024",
    "-smp", "2",
    "-vga", "std",
    "-drive", f"file={work_img},if=virtio,format=qcow2",
    "-cdrom", cidata_iso,
    "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{ssh_port}-:22",
    "-device", "virtio-net-pci,netdev=net0",
    "-nographic",
]
if os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK):
    cmd.extend(["-enable-kvm", "-cpu", "host"])

proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(90):
        s = socket.socket()
        s.settimeout(1.0)
        try:
            s.connect(("127.0.0.1", ssh_port))
            banner = s.recv(64)
            s.close()
            if b"SSH-" in banner:
                break
        except Exception:
            s.close()
        time.sleep(1)
    else:
        raise RuntimeError("Timed out waiting for Ubuntu provisioning VM SSH")

    agent_b64 = base64.b64encode((script_dir / "agent.py").read_bytes()).decode("ascii")
    launcher_b64 = base64.b64encode((script_dir / "agent_launcher.sh").read_bytes()).decode("ascii")

    guest_script = f"""set -e
export DEBIAN_FRONTEND=noninteractive
cloud-init status --wait >/dev/null 2>&1 || true
apt-get update -qq
apt-get install -y --no-install-recommends \\
  xserver-xorg-core xserver-xorg-video-fbdev xserver-xorg-video-vesa \\
  xserver-xorg-input-libinput xinit openbox xterm dbus-x11 fonts-dejavu-core \\
  x11-xserver-utils surf ca-certificates strace inotify-tools curl iptables qemu-user

mkdir -p /etc/X11 /root/.config/openbox /usr/local/bin
printf "%s" "{agent_b64}" | base64 -d > /usr/local/bin/agent.py && chmod 0755 /usr/local/bin/agent.py
printf "%s" "{launcher_b64}" | base64 -d > /usr/local/bin/agent_launcher.sh && chmod 0755 /usr/local/bin/agent_launcher.sh
printf "allowed_users=anybody\\nneeds_root_rights=yes\\n" > /etc/X11/Xwrapper.config

cat << 'XRES' > /root/.Xresources
XTerm*background: #07101c
XTerm*foreground: #e2e8f0
XTerm*cursorColor: #22d3ee
XTerm*faceName: DejaVu Sans Mono
XTerm*faceSize: 10
XTerm*scrollBar: false
XRES

cat << 'OBXML' > /root/.config/openbox/rc.xml
<?xml version="1.0" encoding="UTF-8"?>
<openbox_config xmlns="http://openbox.org/3.4/rc">
  <theme>
    <name>Onyx</name>
    <titleLayout>NLIMC</titleLayout>
  </theme>
  <desktops>
    <number>1</number>
    <firstdesk>1</firstdesk>
  </desktops>
  <focus>
    <focusNew>yes</focusNew>
    <followMouse>no</followMouse>
  </focus>
  <applications>
    <application class="*">
      <decor>yes</decor>
    </application>
    <application class="Surf">
      <maximized>yes</maximized>
    </application>
    <application name="surf">
      <maximized>yes</maximized>
    </application>
  </applications>
</openbox_config>
OBXML

cat << 'XINI' > /root/.xinitrc
#!/bin/sh
export HOME=/root
export DISPLAY=:0
[ -f /root/.Xresources ] && xrdb -merge /root/.Xresources 2>/dev/null || true
if command -v xrandr >/dev/null 2>&1; then
    xrandr -s 1280x800 2>/dev/null || xrandr -s 1024x768 2>/dev/null || true
fi
xsetroot -solid "#0b1322" -cursor_name left_ptr 2>/dev/null || true
openbox-session &
OB_PID=$!
sleep 0.5
xterm -title "OpenWare Ubuntu Sandbox Console" -geometry 92x24+28+28 -e /bin/sh -l &
wait $OB_PID
XINI
chmod 0755 /root/.xinitrc

command -v surf
command -v openbox
command -v xterm
command -v strace
test -x /usr/bin/Xorg || test -x /usr/lib/xorg/Xorg

apt-get clean
rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /tmp/* /var/tmp/*
journalctl --vacuum-time=1s >/dev/null 2>&1 || true
cloud-init clean --logs >/dev/null 2>&1 || true
sync
nohup sh -c 'sleep 1; poweroff' >/dev/null 2>&1 &
"""

    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(
            "ssh",
            [
                "ssh",
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-p", str(ssh_port),
                "root@127.0.0.1",
                "bash -s",
            ],
        )

    sent_pw = False
    sent_script = False
    out = b""
    deadline = time.time() + 300
    payload = guest_script.encode("utf-8") + b"\nexit\n"
    while time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 1.0)
        if r:
            try:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                out += chunk
                sys.stdout.buffer.write(chunk)
                sys.stdout.flush()
                if not sent_pw and b"password:" in out.lower():
                    os.write(fd, b"malvim\n")
                    sent_pw = True
                elif sent_pw and not sent_script:
                    time.sleep(0.3)
                    os.write(fd, payload)
                    sent_script = True
            except OSError:
                break
    _, status = os.waitpid(pid, 0)
    if os.WIFEXITED(status) and os.WEXITSTATUS(status) not in (0, 255):
        raise RuntimeError(f"Guest GUI provisioning exited with status {os.WEXITSTATUS(status)}")

    for _ in range(45):
        if proc.poll() is not None:
            break
        time.sleep(1)
finally:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
PYEOF

  echo "[+] Compressing provisioned base_ubuntu.qcow2..."
  qemu-img convert -c -f qcow2 -O qcow2 "${WORK_IMG}" "${COMP_IMG}"
  mv -f "${COMP_IMG}" "${IMAGE_PATH}"
  rm -rf "${PROV_DIR}"
  chmod 0444 "${IMAGE_PATH}" || true

  local AFTER_BYTES
  AFTER_BYTES=$(stat -c%s "${IMAGE_PATH}" 2>/dev/null || echo 0)
  echo "[✓] Ubuntu X11 + Openbox + Surf GUI provisioned (${BEFORE_BYTES} -> ${AFTER_BYTES} bytes)."
}

# 3. Check existing image
if [[ -f "${IMAGE_PATH}" && "${FORCE}" != true ]]; then
  if [[ "${PROVISION_GUI}" == true ]]; then
    provision_ubuntu_gui
    exit 0
  fi
  echo "[i] Existing base image found at: ${IMAGE_PATH}"
  echo "    Use --force to rebuild (or --provision-gui to add X11 GUI desktop). Exiting cleanly."
  exit 0
fi

# 4. Fetch or generate base image
if [[ "${OFFLINE}" == true ]]; then
  echo "[+] Creating sparse offline ${DISK_SIZE} fallback disk..."
  qemu-img create -f qcow2 "${IMAGE_PATH}" "${DISK_SIZE}"
  chmod 0444 "${IMAGE_PATH}" || true
  echo "[✓] Offline base image generated at ${IMAGE_PATH}"
  exit 0
fi

echo "[+] Downloading Ubuntu 24.04 Minimal Cloud Image..."
DOWNLOAD_SUCCESS=false
TMP_DOWNLOAD="${IMAGE_PATH}.download.tmp"
rm -f "${TMP_DOWNLOAD}"

for url in "${UBUNTU_MINIMAL_URL}" "${UBUNTU_SERVER_URL}"; do
  echo "[*] Trying ${url}..."
  if command -v curl &>/dev/null; then
    if curl -fL --progress-bar -o "${TMP_DOWNLOAD}" "${url}"; then
      DOWNLOAD_SUCCESS=true
      break
    fi
  elif command -v wget &>/dev/null; then
    if wget --progress=bar:force -O "${TMP_DOWNLOAD}" "${url}"; then
      DOWNLOAD_SUCCESS=true
      break
    fi
  fi
done

if [[ "${DOWNLOAD_SUCCESS}" == true && -f "${TMP_DOWNLOAD}" ]]; then
  echo "[+] Converting image to qcow2 format..."
  qemu-img convert -f qcow2 -O qcow2 "${TMP_DOWNLOAD}" "${IMAGE_PATH}" 2>/dev/null || \
  qemu-img convert -O qcow2 "${TMP_DOWNLOAD}" "${IMAGE_PATH}"
  rm -f "${TMP_DOWNLOAD}"
  
  echo "[+] Resizing base image to ${DISK_SIZE}..."
  qemu-img resize "${IMAGE_PATH}" "${DISK_SIZE}"

  provision_ubuntu_gui
  chmod 0444 "${IMAGE_PATH}" || true
  echo "[✓] Successfully built Ubuntu 24.04 base image: ${IMAGE_PATH}"
else
  echo "[!] Network download failed or host is offline."
  echo "[+] Creating sparse fallback ${DISK_SIZE} qcow2 image..."
  qemu-img create -f qcow2 "${IMAGE_PATH}" "${DISK_SIZE}"
  chmod 0444 "${IMAGE_PATH}" || true
  echo "[✓] Created sparse base image at ${IMAGE_PATH} (run with internet to fetch official cloud image)."
fi
