#!/usr/bin/env bash
# ==============================================================================
# MalVim: Windows 10 / 11 Base Image Provisioning & VirtIO Harness
# ==============================================================================
# Provisions base_win10.qcow2 for MalVim QEMU/KVM Hypervisor.
# Sets up Red Hat VirtIO storage & network drivers, Hyper-V enlightenments,
# and in-guest agent daemon.
#
# Output:
#   guest/images/base_win10.qcow2  (40GB sparse golden image)
#   guest/images/virtio-win.iso    (Red Hat VirtIO Windows drivers)
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="${SCRIPT_DIR}/images"
DISK_IMAGE="${OUTPUT_DIR}/base_win10.qcow2"
VIRTIO_ISO="${OUTPUT_DIR}/virtio-win.iso"
WIN_ISO="${1:-${OUTPUT_DIR}/win10.iso}"
DISK_SIZE="40G"

VIRTIO_URL="https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso"

echo "=========================================================="
echo " MalVim Windows Guest Provisioning & VirtIO Harness"
echo "=========================================================="

mkdir -p "${OUTPUT_DIR}"

# 1. Check prerequisite host tools
echo "[+] Checking host virtualization tools..."
for tool in qemu-system-x86_64 qemu-img; do
  if ! command -v "${tool}" &>/dev/null; then
    echo "[-] Error: Required tool '${tool}' not found. Install qemu-system-x86."
    exit 1
  fi
done

if [[ ! -w /dev/kvm ]]; then
  echo "[!] Warning: /dev/kvm not writable by current user. Hardware acceleration disabled or restricted."
fi

# 2. Download Red Hat VirtIO Drivers ISO
if [[ ! -f "${VIRTIO_ISO}" ]]; then
  echo "[+] Downloading official Red Hat VirtIO Windows driver ISO..."
  TMP_VIRTIO="${VIRTIO_ISO}.tmp"
  if command -v curl &>/dev/null; then
    curl -fLC - -o "${TMP_VIRTIO}" "${VIRTIO_URL}"
  elif command -v wget &>/dev/null; then
    wget -c -O "${TMP_VIRTIO}" "${VIRTIO_URL}"
  else
    echo "[-] Error: curl or wget required to download VirtIO drivers."
    exit 1
  fi
  mv "${TMP_VIRTIO}" "${VIRTIO_ISO}"
  echo "[✓] Downloaded virtio-win.iso"
else
  echo "[✓] Existing VirtIO driver ISO found at ${VIRTIO_ISO}"
fi

# 3. Create sparse 40GB QCOW2 disk image
if [[ ! -f "${DISK_IMAGE}" ]]; then
  echo "[+] Creating ${DISK_SIZE} sparse QCOW2 disk image at ${DISK_IMAGE}..."
  qemu-img create -f qcow2 "${DISK_IMAGE}" "${DISK_SIZE}"
  echo "[✓] Created sparse base disk image."
else
  echo "[*] Existing base disk image found: ${DISK_IMAGE}"
fi

# 4. Check Windows installation ISO
if [[ ! -f "${WIN_ISO}" ]]; then
  cat << EOF

================================================================================
[*] ACTION REQUIRED: Windows 10 ISO not found at:
    ${WIN_ISO}

To provision Windows 10 base image:
1. Download Windows 10 Enterprise Evaluation or Windows 10 22H2 ISO:
   https://www.microsoft.com/en-us/evalcenter/download-windows-10-enterprise
2. Place the ISO file at:
   ${OUTPUT_DIR}/win10.iso
3. Re-run this script:
   ./guest/build_windows.sh "${OUTPUT_DIR}/win10.iso"
================================================================================
EOF
  exit 0
fi

# 5. Launch interactive QEMU installer harness
echo "[+] Starting QEMU Windows installation session..."
echo "[+] VNC Display accessible at 127.0.0.1:5900 (:0) or noVNC"
echo ""
echo "=== INSTALLATION INSTRUCTIONS ==="
echo "1. In Windows Setup, choose 'Custom: Install Windows only (advanced)'."
echo "2. If disk is not detected, click 'Load driver' -> Browse:"
echo "   Select CD Drive (virtio-win) -> viostor -> w10 -> amd64 -> OK."
echo "3. Also install network driver: NetKVM -> w10 -> amd64."
echo "4. Complete installation. Once booted to desktop:"
echo "   - Open VirtIO CD drive and run 'virtio-win-gt-x64.msi' (Guest Tools)."
echo "   - Open PowerShell as Administrator and configure auto-logon & agent:"
echo "     reg add \"HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v AutoAdminLogon /t REG_SZ /d 1 /f"
echo "     reg add \"HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\" /v DefaultUserName /t REG_SZ /d malvim /f"
echo "   - Copy guest/agent.py to C:\\MalVim\\agent.py and configure Task Scheduler."
echo "================================="
echo ""

exec qemu-system-x86_64 \
  -enable-kvm \
  -m 4096 \
  -smp 2 \
  -cpu host,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time \
  -machine q35 \
  -drive file="${DISK_IMAGE}",if=virtio,format=qcow2 \
  -cdrom "${WIN_ISO}" \
  -drive file="${VIRTIO_ISO}",media=cdrom \
  -boot order=d,menu=on \
  -netdev user,id=net0 \
  -device virtio-net-pci,netdev=net0 \
  -device virtio-serial-pci \
  -chardev socket,path=/tmp/malvim_agent.sock,server=on,wait=off,id=agent_ch \
  -device virtserialport,chardev=agent_ch,name=malvim.agent \
  -vnc 127.0.0.1:0
