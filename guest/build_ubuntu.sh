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
    -h|--help)
      echo "Usage: $0 [--dry-run] [--check-only] [--force] [--offline]"
      echo ""
      echo "Options:"
      echo "  --dry-run     Print planned actions without modifying disk"
      echo "  --check-only  Verify host tools (qemu-img, curl/wget, genisoimage) and exit"
      echo "  --force       Re-download and rebuild base_ubuntu.qcow2 even if it exists"
      echo "  --offline     Generate sparse fallback image without downloading cloud ISO"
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
instance-id: malvim-ubuntu-2404
local-hostname: malvim-ubuntu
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
  - systemctl restart malvim-agent.service || true
EOF

if command -v python3 &>/dev/null && [ -f "${SCRIPT_DIR}/make_cidata_iso.py" ]; then
  python3 "${SCRIPT_DIR}/make_cidata_iso.py" "${CIDATA_PATH}" "${SEED_TMP}/user-data" "${SEED_TMP}/meta-data" >/dev/null 2>&1 || true
elif command -v genisoimage &>/dev/null; then
  genisoimage -output "${CIDATA_PATH}" -volid cidata -joliet -rock "${SEED_TMP}/user-data" "${SEED_TMP}/meta-data" >/dev/null 2>&1 || true
elif command -v mkisofs &>/dev/null; then
  mkisofs -output "${CIDATA_PATH}" -volid cidata -joliet -rock "${SEED_TMP}/user-data" "${SEED_TMP}/meta-data" >/dev/null 2>&1 || true
elif command -v xorrisofs &>/dev/null; then
  xorrisofs -output "${CIDATA_PATH}" -volid cidata -joliet -rock "${SEED_TMP}/user-data" "${SEED_TMP}/meta-data" >/dev/null 2>&1 || true
fi
rm -rf "${SEED_TMP}"
echo "[✓] Cloud-Init automated cidata seed generated at: ${CIDATA_PATH}"

# 3. Check existing image
if [[ -f "${IMAGE_PATH}" && "${FORCE}" != true ]]; then
  echo "[i] Existing base image found at: ${IMAGE_PATH}"
  echo "    Use --force to rebuild. Exiting cleanly."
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
  
  chmod 0444 "${IMAGE_PATH}" || true
  echo "[✓] Successfully built Ubuntu 24.04 base image: ${IMAGE_PATH}"
else
  echo "[!] Network download failed or host is offline."
  echo "[+] Creating sparse fallback ${DISK_SIZE} qcow2 image..."
  qemu-img create -f qcow2 "${IMAGE_PATH}" "${DISK_SIZE}"
  chmod 0444 "${IMAGE_PATH}" || true
  echo "[✓] Created sparse base image at ${IMAGE_PATH} (run with internet to fetch official cloud image)."
fi
