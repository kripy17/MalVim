#!/usr/bin/env bash
# ==============================================================================
# MalVim: Windows 10 / 11 Base Image Provisioning & VirtIO Harness
# ==============================================================================
# Provisions base_win10.qcow2 for MalVim QEMU/KVM Hypervisor.
# Sets up Red Hat VirtIO storage & network drivers, Hyper-V enlightenments,
# Dell OptiPlex anti-sandbox cloaking, automated unattended setup,
# Windows Defender/UAC/SmartScreen neutralization, and SOC tooling staging.
#
# Output:
#   guest/images/base_win10.qcow2  (40GB sparse golden image)
#   guest/images/virtio-win.iso    (Red Hat VirtIO Windows drivers)
#   guest/images/unattend.iso      (Automated setup media, if ISO tool available)
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="${SCRIPT_DIR}/images"
PROVISION_DIR="${SCRIPT_DIR}/provision_windows"
DISK_IMAGE="${OUTPUT_DIR}/base_win10.qcow2"
VIRTIO_ISO="${OUTPUT_DIR}/virtio-win.iso"
UNATTEND_ISO="${OUTPUT_DIR}/unattend.iso"
DISK_SIZE="40G"

VIRTIO_URL="https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso"

WIN_ISO=""
DRY_RUN=false
CHECK_ONLY=false

# Parse command line options
for arg in "$@"; do
  case "${arg}" in
    --dry-run)
      DRY_RUN=true
      ;;
    --check-only)
      CHECK_ONLY=true
      ;;
    -h|--help)
      echo "Usage: $0 [WIN_ISO_PATH] [--dry-run] [--check-only]"
      echo ""
      echo "Arguments:"
      echo "  WIN_ISO_PATH    Path to Windows 10/11 Installation ISO (default: guest/images/win10.iso)"
      echo "  --dry-run       Print planned QEMU execution command without launching VM"
      echo "  --check-only    Verify prerequisites and provision scripts and exit"
      exit 0
      ;;
    *)
      if [[ -z "${WIN_ISO}" && "${arg}" != --* ]]; then
        WIN_ISO="${arg}"
      fi
      ;;
  esac
done

if [[ -z "${WIN_ISO}" ]]; then
  WIN_ISO="${OUTPUT_DIR}/win10.iso"
fi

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

HAS_KVM=false
if [[ -w /dev/kvm ]]; then
  HAS_KVM=true
  echo "[✓] Hardware KVM acceleration is available."
else
  echo "[!] Warning: /dev/kvm not writable by current user. Hardware acceleration disabled."
fi

# 2. Check unattended provisioning scripts
echo "[+] Verifying unattended provisioning assets in ${PROVISION_DIR}..."
if [[ -f "${SCRIPT_DIR}/win_agent.py" ]]; then
  cp -f "${SCRIPT_DIR}/win_agent.py" "${PROVISION_DIR}/win_agent.py"
fi
REQUIRED_ASSETS=(
  "autounattend.xml"
  "provision_neutralize.ps1"
  "setup_soc_tools.ps1"
  "sysmonconfig-export.xml"
  "win_agent.py"
)
for asset in "${REQUIRED_ASSETS[@]}"; do
  if [[ ! -f "${PROVISION_DIR}/${asset}" ]]; then
    echo "[-] Error: Required provisioning file '${PROVISION_DIR}/${asset}' is missing!"
    exit 1
  fi
  echo "    [✓] Found ${asset}"
done

# If only checking prerequisites and scripts, stop here
if [[ "${CHECK_ONLY}" == true ]]; then
  echo "[✓] All prerequisites and provisioning assets verified successfully."
  exit 0
fi

# 3. Download Red Hat VirtIO Drivers ISO if missing
if [[ ! -f "${VIRTIO_ISO}" ]]; then
  if [[ "${DRY_RUN}" == true ]]; then
    echo "[*] [dry-run] VirtIO driver ISO will be downloaded from: ${VIRTIO_URL}"
  else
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
  fi
else
  echo "[✓] Existing VirtIO driver ISO found at ${VIRTIO_ISO}"
fi

# 4. Create sparse 40GB QCOW2 disk image if missing
if [[ ! -f "${DISK_IMAGE}" ]]; then
  if [[ "${DRY_RUN}" == true ]]; then
    echo "[*] [dry-run] Sparse 40GB QCOW2 disk image will be created at ${DISK_IMAGE}"
  else
    echo "[+] Creating ${DISK_SIZE} sparse QCOW2 disk image at ${DISK_IMAGE}..."
    qemu-img create -f qcow2 "${DISK_IMAGE}" "${DISK_SIZE}"
    echo "[✓] Created sparse base disk image."
  fi
else
  echo "[*] Existing base disk image found: ${DISK_IMAGE}"
fi

# 5. Build OEMDRV Unattended Media
UNATTEND_DRIVE_ARGS=()
ISO_TOOL=""
for tool in genisoimage mkisofs xorrisofs; do
  if command -v "${tool}" &>/dev/null; then
    ISO_TOOL="${tool}"
    break
  fi
done

PYTHON_BIN=""
if [[ -f "${SCRIPT_DIR}/../.venv/bin/python3" ]]; then
  PYTHON_BIN="${SCRIPT_DIR}/../.venv/bin/python3"
elif command -v python3 &>/dev/null; then
  PYTHON_BIN="python3"
fi

if [[ -n "${PYTHON_BIN}" && -f "${SCRIPT_DIR}/make_unattend_iso.py" ]]; then
  echo "[+] Building unattended OEMDRV ISO with ${PYTHON_BIN}..."
  "${PYTHON_BIN}" "${SCRIPT_DIR}/make_unattend_iso.py" "${UNATTEND_ISO}" "${PROVISION_DIR}" 2>/dev/null || true
  if [[ -f "${UNATTEND_ISO}" ]]; then
    echo "[✓] Built unattended installation media at ${UNATTEND_ISO}"
    UNATTEND_DRIVE_ARGS=("-drive" "file=${UNATTEND_ISO},media=cdrom")
  fi
fi

if [[ ${#UNATTEND_DRIVE_ARGS[@]} -eq 0 && -n "${ISO_TOOL}" ]]; then
  echo "[+] Building unattended ISO using ${ISO_TOOL} (OEMDRV)..."
  "${ISO_TOOL}" -J -r -V "OEMDRV" -o "${UNATTEND_ISO}" "${PROVISION_DIR}" 2>/dev/null || true
  if [[ -f "${UNATTEND_ISO}" ]]; then
    echo "[✓] Built unattended installation media at ${UNATTEND_ISO}"
    UNATTEND_DRIVE_ARGS=("-drive" "file=${UNATTEND_ISO},media=cdrom")
  fi
fi

if [[ ${#UNATTEND_DRIVE_ARGS[@]} -eq 0 ]]; then
  echo "[*] Using QEMU virtual VFAT CD-ROM drive for unattended setup media..."
  UNATTEND_DRIVE_ARGS=("-drive" "file=fat:ro:${PROVISION_DIR},media=cdrom,readonly=on")
fi

# 6. Check Windows installation ISO
if [[ ! -f "${WIN_ISO}" && "${DRY_RUN}" != true ]]; then
  cat << EOF

================================================================================
[*] ACTION REQUIRED: Windows 10/11 ISO not found at:
    ${WIN_ISO}

To provision Windows 10/11 base image:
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

# 7. Construct QEMU command
QEMU_CMD=(
  qemu-system-x86_64
  -m 4096
  -smp 2
  -machine q35
  -vga std
  -drive "file=${DISK_IMAGE},if=virtio,format=qcow2"
  -cdrom "${WIN_ISO}"
  -drive "file=${VIRTIO_ISO},media=cdrom"
  "${UNATTEND_DRIVE_ARGS[@]}"
  -boot "order=d,menu=on"
  -netdev "user,id=net0"
  -device "virtio-net-pci,netdev=net0"
  -device "virtio-serial-pci"
  -chardev "socket,path=/tmp/malvim_agent.sock,server=on,wait=off,id=agent_ch"
  -device "virtserialport,chardev=agent_ch,name=malvim.agent"
  -smbios 'type=0,vendor="American Megatrends Inc.",version="F.20",date="06/15/2022"'
  -smbios 'type=1,manufacturer="Dell Inc.",product="OptiPlex 7090",version="1.0",serial="CN0G87654321"'
  -smbios 'type=2,manufacturer="Dell Inc.",product="0XG59M"'
  -vnc "127.0.0.1:0"
)

if [[ "${HAS_KVM}" == true ]]; then
  QEMU_CMD+=(
    -enable-kvm
    -cpu "host,kvm=off,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time,hv_vendor_id=null"
  )
else
  QEMU_CMD+=(
    -cpu "qemu64,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time"
  )
fi

echo "[+] Configured QEMU Windows Provisioning Harness."
if [[ "${DRY_RUN}" == true ]]; then
  echo "[*] Dry-run enabled. Command to execute:"
  echo "${QEMU_CMD[@]}"
  exit 0
fi

echo "[+] Starting QEMU Windows automated installation session..."
echo "[+] VNC Display accessible at 127.0.0.1:5900 (:0)"
echo "[*] Windows Setup will automatically read autounattend.xml and install VirtIO drivers."

exec "${QEMU_CMD[@]}"
