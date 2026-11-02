#!/usr/bin/env bash
# ==============================================================================
# MalVim: Automated Guest Base Image Builder (Alpine Linux Minimal Cloud Base)
# ==============================================================================
# Builds or downloads a clean, bootable Alpine Linux qcow2 base image.
#
# Output: guest/images/base_linux.qcow2 (Read-only golden image)
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="${SCRIPT_DIR}/images"
IMAGE_PATH="${OUTPUT_DIR}/base_linux.qcow2"
DISK_SIZE="10G"
ALPINE_CLOUD_URL="https://dl-cdn.alpinelinux.org/alpine/v3.20/releases/cloud/nocloud_alpine-3.20.3-x86_64-bios-tiny-r0.qcow2"

echo "=========================================================="
echo " MalVim Guest Image Builder: Minimal Alpine Linux Base"
echo "=========================================================="

mkdir -p "${OUTPUT_DIR}"

if [[ -f "${IMAGE_PATH}" ]]; then
  echo "[!] Golden base image already exists at: ${IMAGE_PATH}"
  echo "[+] Validating qcow2 format..."
  qemu-img info "${IMAGE_PATH}"
  chmod 0444 "${IMAGE_PATH}" || true
  echo "[✓] Base image validated and set read-only (0444)."
  exit 0
fi

echo "[+] Attempting to download bootable Alpine Linux Cloud qcow2 image..."
TMP_IMG="${IMAGE_PATH}.tmp"

if command -v curl &>/dev/null && curl -fsSL -o "${TMP_IMG}" "${ALPINE_CLOUD_URL}"; then
  mv "${TMP_IMG}" "${IMAGE_PATH}"
  echo "[✓] Successfully downloaded bootable Alpine cloud image."
elif command -v wget &>/dev/null && wget -q -O "${TMP_IMG}" "${ALPINE_CLOUD_URL}"; then
  mv "${TMP_IMG}" "${IMAGE_PATH}"
  echo "[✓] Successfully downloaded bootable Alpine cloud image."
else
  echo "[!] Network download failed or offline; allocating sparse ${DISK_SIZE} fallback disk..."
  qemu-img create -f qcow2 "${IMAGE_PATH}" "${DISK_SIZE}"
fi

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

chmod 0444 "${IMAGE_PATH}" || true

echo "=========================================================="
echo " MalVim Base Image Ready: ${IMAGE_PATH}"
echo " File permissions set to read-only (0444)"
echo "=========================================================="
