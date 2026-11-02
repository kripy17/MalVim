#!/usr/bin/env bash
# ==============================================================================
# MalVim: Automated Guest Base Image Builder (Alpine Linux Desktop / Minimal)
# ==============================================================================
# Builds a clean, minimal Alpine Linux qcow2 base image with Python 3 and
# MalVim's in-guest VirtIO agent pre-configured as a boot service.
#
# Output: guest/images/base_linux.qcow2 (Read-only golden image)
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="${SCRIPT_DIR}/images"
IMAGE_PATH="${OUTPUT_DIR}/base_linux.qcow2"
DISK_SIZE="10G"
ALPINE_BRANCH="v3.20"
ALPINE_MIRROR="https://dl-cdn.alpinelinux.org/alpine/${ALPINE_BRANCH}/releases/x86_64"

echo "=========================================================="
echo " MalVim Guest Image Builder: Minimal Alpine Linux Base"
echo "=========================================================="

mkdir -p "${OUTPUT_DIR}"

if [[ -f "${IMAGE_PATH}" ]]; then
  echo "[!] Golden base image already exists at: ${IMAGE_PATH}"
  echo "    Delete or move it if you wish to rebuild from scratch."
  exit 0
fi

# 1. Create sparse qcow2 disk
echo "[+] Allocating sparse ${DISK_SIZE} qcow2 image at ${IMAGE_PATH}..."
qemu-img create -f qcow2 "${IMAGE_PATH}" "${DISK_SIZE}"

# 2. Setup agent service configuration template
cat << 'EOF' > "${SCRIPT_DIR}/malvim-agent.service"
#!/sbin/openrc-run
description="MalVim In-Guest VirtIO Sensor Agent"

command="/usr/bin/python3"
command_args="/usr/local/bin/agent.py --virtio-port /dev/virtio-ports/malvim.agent"
command_background=true
pidfile="/run/malvim-agent.pid"

depend() {
  need dev
  after localmount
}
EOF

echo "[+] Service definition created: ${SCRIPT_DIR}/malvim-agent.service"

cat << EOF
==========================================================
 Alpine VM Image Initialized.
==========================================================
Next steps for provisioning:
1. Boot the installation ISO:
   qemu-system-x86_64 -enable-kvm -m 2048 -smp 2 \\
     -drive file=${IMAGE_PATH},format=qcow2 \\
     -cdrom alpine-standard-x86_64.iso -boot d

2. Inside Alpine guest:
   apk add python3 bash coreutils
   cp agent.py /usr/local/bin/agent.py
   chmod +x /usr/local/bin/agent.py
   cp malvim-agent.service /etc/init.d/malvim-agent
   chmod +x /etc/init.d/malvim-agent
   rc-update add malvim-agent default

3. Shutdown and lock base image as read-only:
   chmod 0444 ${IMAGE_PATH}
==========================================================
EOF
