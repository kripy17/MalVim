#!/usr/bin/env bash
# ==============================================================================
# MalVim: Automated Guest Base Image Builder (Alpine Linux Minimal Cloud Base)
# ==============================================================================
# Builds or downloads a clean, bootable Alpine Linux qcow2 base image.
# Injects tty0 console configuration, guest agent auto-start, and disables
# cloud-init timeout waits.
#
# Output:
#   guest/images/base_linux.qcow2  (Read-only golden image)
#   guest/images/vmlinuz-virt      (Direct kernel boot)
#   guest/images/initramfs-virt    (Direct initramfs boot)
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

if [[ ! -f "${IMAGE_PATH}" ]]; then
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
fi

# Extract vmlinuz-virt and initramfs-virt for sub-second direct kernel boot
echo "[+] Extracting direct kernel boot components..."
if command -v 7z &>/dev/null; then
  7z e "${IMAGE_PATH}" boot/vmlinuz-virt boot/initramfs-virt -o"${OUTPUT_DIR}" -y >/dev/null 2>&1 || true
fi

# Inject console=tty0, guest agent, and disable cloud-init if debugfs is present
if command -v debugfs &>/dev/null; then
  echo "[+] Injecting MalVim agent and console=tty0 inittab..."
  chmod 0644 "${IMAGE_PATH}" || true
  RAW_IMG="${IMAGE_PATH}.raw"
  qemu-img convert -f qcow2 -O raw "${IMAGE_PATH}" "${RAW_IMG}"

  # Ensure at least 1536M ext4 rootfs capacity so python3 + strace + X11 + Openbox + Chromium install cleanly
  CUR_BYTES=$(stat -c%s "${RAW_IMG}" 2>/dev/null || echo 0)
  TARGET_BYTES=$((1536 * 1024 * 1024))
  if [[ "${CUR_BYTES}" -lt "${TARGET_BYTES}" ]] && command -v resize2fs &>/dev/null; then
    echo "[+] Expanding Alpine rootfs to 1536M for python3 + strace + X11 GUI desktop & Chromium..."
    truncate -s 1536M "${RAW_IMG}"
    e2fsck -fy "${RAW_IMG}" >/dev/null 2>&1 || true
    resize2fs "${RAW_IMG}" >/dev/null 2>&1 || true
  fi

  # Install core telemetry + X11 GUI desktop + Chromium via ephemeral headless QEMU if missing
  HAS_PY3=$(debugfs -R "stat usr/bin/python3" "${RAW_IMG}" 2>&1 | grep -c "Type: regular\|Type: symlink" || true)
  HAS_STRACE=$(debugfs -R "stat usr/bin/strace" "${RAW_IMG}" 2>&1 | grep -c "Type: regular" || true)
  HAS_IPTABLES=$(debugfs -R "stat sbin/iptables" "${RAW_IMG}" 2>&1 | grep -c "Type: regular\|Type: symlink" || true)
  if [[ "${HAS_IPTABLES}" -eq 0 ]]; then
    HAS_IPTABLES=$(debugfs -R "stat usr/sbin/iptables" "${RAW_IMG}" 2>&1 | grep -c "Type: regular\|Type: symlink" || true)
  fi
  HAS_XORG=$(debugfs -R "stat usr/bin/Xorg" "${RAW_IMG}" 2>&1 | grep -c "Type: regular\|Type: symlink" || true)
  HAS_OPENBOX=$(debugfs -R "stat usr/bin/openbox" "${RAW_IMG}" 2>&1 | grep -c "Type: regular\|Type: symlink" || true)
  HAS_CHROMIUM=$(debugfs -R "stat usr/bin/chromium" "${RAW_IMG}" 2>&1 | grep -c "Type: regular\|Type: symlink" || true)
  HAS_EUDEV=$(debugfs -R "stat sbin/udevd" "${RAW_IMG}" 2>&1 | grep -c "Type: regular\|Type: symlink" || true)
  if [[ "${HAS_PY3}" -eq 0 || "${HAS_STRACE}" -eq 0 || "${HAS_IPTABLES}" -eq 0 || "${HAS_XORG}" -eq 0 || "${HAS_OPENBOX}" -eq 0 || "${HAS_CHROMIUM}" -eq 0 || "${HAS_EUDEV}" -eq 0 ]] && command -v qemu-system-x86_64 &>/dev/null && [[ -f "${OUTPUT_DIR}/vmlinuz-virt" && -f "${OUTPUT_DIR}/initramfs-virt" ]]; then
    echo "[+] Provisioning python3, strace, inotify-tools, curl, sshd, iptables, X11, Openbox, xterm & Chromium inside Alpine image..."
    PROV_TMP=$(mktemp -d /tmp/malvim_prov_XXXXXX)
    cat << 'EOF' > "${PROV_TMP}/prov_inittab"
::sysinit:/sbin/openrc sysinit
::sysinit:/sbin/openrc boot
::wait:/sbin/openrc default
::once:/usr/local/bin/openware_provision.sh
::shutdown:/sbin/openrc shutdown
EOF
    cat << 'EOF' > "${PROV_TMP}/openware_provision.sh"
#!/bin/sh
exec > /dev/ttyS0 2>&1
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
echo "=== [OPENWARE PROV START] ==="
[ -s /etc/resolv.conf ] || printf "nameserver 10.0.2.3\n" > /etc/resolv.conf
apk update && apk add --no-cache \
  python3 strace inotify-tools curl openssh-server iptables \
  xorg-server xf86-video-fbdev xf86-video-vesa xf86-input-libinput xf86-input-evdev \
  xinit openbox xterm ttf-dejavu dbus chromium eudev xsetroot
RC=$?
rm -rf /var/cache/apk/* /tmp/* 2>/dev/null || true
echo "=== [OPENWARE_PROVISION_RC=${RC}] ==="
sync
poweroff -f
EOF
    debugfs -w -R "rm etc/inittab" "${RAW_IMG}" >/dev/null 2>&1 || true
    debugfs -w -R "write ${PROV_TMP}/prov_inittab etc/inittab" "${RAW_IMG}" >/dev/null 2>&1
    debugfs -w -R "sif etc/inittab mode 0100644" "${RAW_IMG}" >/dev/null 2>&1
    debugfs -w -R "rm usr/local/bin/openware_provision.sh" "${RAW_IMG}" >/dev/null 2>&1 || true
    debugfs -w -R "write ${PROV_TMP}/openware_provision.sh usr/local/bin/openware_provision.sh" "${RAW_IMG}" >/dev/null 2>&1
    debugfs -w -R "sif usr/local/bin/openware_provision.sh mode 0100755" "${RAW_IMG}" >/dev/null 2>&1
    e2fsck -fy "${RAW_IMG}" >/dev/null 2>&1 || true

    KVM_FLAGS=""
    if [[ -r /dev/kvm && -w /dev/kvm ]]; then
      KVM_FLAGS="-enable-kvm -cpu host"
    else
      KVM_FLAGS="-cpu qemu64"
    fi

    timeout 150 qemu-system-x86_64 \
      ${KVM_FLAGS} \
      -m 512 \
      -smp 2 \
      -display none \
      -no-reboot \
      -serial "file:${PROV_TMP}/provision.log" \
      -kernel "${OUTPUT_DIR}/vmlinuz-virt" \
      -initrd "${OUTPUT_DIR}/initramfs-virt" \
      -append "root=/dev/vda rw rootflags=rw modules=ext4,virtio_pci,virtio_blk,virtio_net console=ttyS0,115200n8 ds=nocloud;s=/dev/null" \
      -drive "file=${RAW_IMG},format=raw,if=virtio,cache=writeback" \
      -netdev "user,id=net0" \
      -device "virtio-net-pci,netdev=net0" || true

    tail -n 20 "${PROV_TMP}/provision.log" || true
    e2fsck -fy "${RAW_IMG}" >/dev/null 2>&1 || true
    debugfs -w -R "rm usr/local/bin/openware_provision.sh" "${RAW_IMG}" >/dev/null 2>&1 || true
    rm -rf "${PROV_TMP}"
  fi
  e2fsck -fy "${RAW_IMG}" >/dev/null 2>&1 || true

  TMP_DIR=$(mktemp -d /tmp/malvim_inject_XXXXXX)
  
  # 1. Custom inittab: dedicate VT1 to Xorg GUI desktop, keep tty2 & ttyS0 login shells + agent launcher
  cat << 'EOF' > "${TMP_DIR}/inittab"
# /etc/inittab
::sysinit:/sbin/openrc sysinit
::sysinit:/sbin/openrc boot
::wait:/sbin/openrc default

# Auto-login root shell on tty2 and ttyS0 (VT1 reserved for Xorg :0 GUI desktop)
tty2::respawn:/sbin/getty -n -l /bin/sh 38400 tty2
ttyS0::respawn:/sbin/getty -n -l /bin/sh 115200 ttyS0 vt100

# MalVim in-guest agent daemon
::respawn:/usr/local/bin/agent_launcher.sh

::ctrlaltdel:/sbin/reboot
::shutdown:/sbin/openrc shutdown
EOF

  # 2. Extlinux config with console=tty0 and ds=nocloud;s=/dev/null
  cat << 'EOF' > "${TMP_DIR}/extlinux.conf"
SERIAL ttyS0 115200
DEFAULT virt
PROMPT 0
TIMEOUT 1
LABEL virt
  MENU DEFAULT
  MENU LABEL Linux virt
  LINUX vmlinuz-virt
  INITRD initramfs-virt
  APPEND root=/dev/vda rw rootflags=rw modules=ext4,virtio_pci,virtio_blk console=tty0 console=ttyS0,115200n8 ds=nocloud;s=/dev/null
EOF

  # 3. Agent launcher wrapper
  cat << 'EOF' > "${TMP_DIR}/agent_launcher.sh"
#!/bin/sh
modprobe 9pnet_virtio 9p virtio_console 2>/dev/null || true
mkdir -p /mnt/guest 2>/dev/null
mount -t 9p -o trans=virtio,version=9p2000.L guest_share /mnt/guest 2>/dev/null || true

# Stage and trust MalVim In-Guest Root CA if present in guest share
if [ -f /mnt/guest/ca.crt ]; then
    mkdir -p /usr/local/share/ca-certificates 2>/dev/null
    cp /mnt/guest/ca.crt /usr/local/share/ca-certificates/malvim-ca.crt 2>/dev/null || true
    update-ca-certificates 2>/dev/null || true
fi

# Ensure Direct SSH Bridge (port 22 -> host loopback) is configured and running
if [ -x /usr/sbin/sshd ]; then
    mkdir -p /etc/ssh/sshd_config.d /var/empty /run 2>/dev/null || true
    printf "PermitRootLogin yes\nPasswordAuthentication yes\nKbdInteractiveAuthentication yes\n" > /etc/ssh/sshd_config.d/99-openware.conf 2>/dev/null || true
    if grep -qE '^root:[!*]' /etc/shadow 2>/dev/null; then
        echo "root:malvim" | chpasswd 2>/dev/null || true
    fi
    [ -f /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -A >/dev/null 2>&1 || true
    if [ ! -f /run/sshd.pid ] || ! kill -0 "$(cat /run/sshd.pid 2>/dev/null)" 2>/dev/null; then
        /usr/sbin/sshd >/dev/null 2>&1 || true
    fi
fi

# Ensure guest IPv4 default route exists even under QEMU SLIRP restrict=on so OUTPUT DNAT routes external IPs cleanly
if ip addr show dev eth0 2>/dev/null | grep -q "inet "; then
    ip route replace default via 192.168.100.2 dev eth0 2>/dev/null || ip route replace default via 192.168.100.1 dev eth0 2>/dev/null || true
else
    ip addr add 192.168.100.15/24 dev eth0 2>/dev/null || true
    ip link set eth0 up 2>/dev/null || true
    ip route replace default via 192.168.100.2 dev eth0 2>/dev/null || true
fi

# Transparent All-IP C2 Redirection to QEMU Host SLIRP Sinks (192.168.100.2)
for _m in ip_tables iptable_nat nf_nat xt_tcpudp xt_multiport nft_compat nft_nat; do
    modprobe "$_m" 2>/dev/null || true
done
if command -v iptables >/dev/null 2>&1 && ! iptables -t nat -S OUTPUT 2>/dev/null | grep -q "192.168.100.2:4444"; then
    iptables -t nat -A OUTPUT -d 127.0.0.0/8 -j RETURN 2>/dev/null || true
    iptables -t nat -A OUTPUT -d 192.168.100.0/24 -j RETURN 2>/dev/null || true
    iptables -t nat -A OUTPUT -p tcp --dport 80 -j DNAT --to-destination 192.168.100.2:80 2>/dev/null || true
    iptables -t nat -A OUTPUT -p tcp --dport 8080 -j DNAT --to-destination 192.168.100.2:80 2>/dev/null || true
    iptables -t nat -A OUTPUT -p tcp --dport 443 -j DNAT --to-destination 192.168.100.2:443 2>/dev/null || true
    iptables -t nat -A OUTPUT -p tcp --dport 8443 -j DNAT --to-destination 192.168.100.2:443 2>/dev/null || true
    iptables -t nat -A OUTPUT -p tcp --dport 25 -j DNAT --to-destination 192.168.100.2:25 2>/dev/null || true
    iptables -t nat -A OUTPUT -p tcp --dport 587 -j DNAT --to-destination 192.168.100.2:25 2>/dev/null || true
    iptables -t nat -A OUTPUT -p tcp --dport 21 -j DNAT --to-destination 192.168.100.2:21 2>/dev/null || true
    iptables -t nat -A OUTPUT -p tcp --dport 6667 -j DNAT --to-destination 192.168.100.2:6667 2>/dev/null || true
    iptables -t nat -A OUTPUT -p tcp --dport 445 -j DNAT --to-destination 192.168.100.2:445 2>/dev/null || true
    iptables -t nat -A OUTPUT -p udp --dport 53 -j DNAT --to-destination 192.168.100.2:53 2>/dev/null || true
    iptables -t nat -A OUTPUT -p tcp --dport 53 -j DNAT --to-destination 192.168.100.2:53 2>/dev/null || true
    iptables -t nat -A OUTPUT -p tcp ! -d 192.168.100.0/24 -j DNAT --to-destination 192.168.100.2:4444 2>/dev/null || true
fi

# Allow virtual memory overcommit so Chromium V8 CodeRange mmaps cleanly inside 512 MB microVMs
sysctl -w vm.overcommit_memory=1 >/dev/null 2>&1 || true

# Start X11 + Openbox GUI Desktop on DISPLAY=:0 (VT1) cleanly in background if provisioned
if [ -x /usr/bin/Xorg ] && [ ! -S /tmp/.X11-unix/X0 ]; then
    mkdir -p /dev/shm /run/dbus /tmp/.X11-unix 2>/dev/null || true
    chmod 1777 /tmp/.X11-unix 2>/dev/null || true
    mountpoint -q /dev/shm 2>/dev/null || mount -t tmpfs tmpfs /dev/shm 2>/dev/null || true
    for _m in bochs simpledrm evdev uhci_hcd ehci_pci xhci_pci usbhid hid_generic; do
        modprobe "$_m" 2>/dev/null || true
    done
    if command -v udevd >/dev/null 2>&1 && ! pgrep -x udevd >/dev/null 2>&1; then
        udevd --daemon 2>/dev/null || true
        udevadm trigger --type=subsystems --action=add 2>/dev/null || true
        udevadm trigger --type=devices --action=add 2>/dev/null || true
        udevadm settle --timeout=2 2>/dev/null || true
    fi
    if [ ! -f /run/malvim-x11.pid ] || ! kill -0 "$(cat /run/malvim-x11.pid 2>/dev/null)" 2>/dev/null; then
        dbus-uuidgen --ensure 2>/dev/null || true
        pgrep -x dbus-daemon >/dev/null 2>&1 || dbus-daemon --system --fork 2>/dev/null || true
        nohup sh -c 'HOME=/root DISPLAY=:0 exec xinit /root/.xinitrc -- /usr/bin/Xorg :0 vt1 -nolisten tcp -noreset' >/tmp/xorg_boot.log 2>&1 &
        echo $! > /run/malvim-x11.pid
    fi
fi

PORT=""
for p in /dev/virtio-ports/malvim.agent /dev/virtio-ports/malvim_agent /dev/vport0p1 /dev/vport1p1 /dev/vport2p1; do
    if [ -e "$p" ]; then
        PORT="$p"
        break
    fi
done

[ -z "$PORT" ] && { echo "[malvim_agent] Waiting for virtio port..." > /dev/kmsg 2>/dev/null || true; sleep 1; exit 0; }
echo "[malvim_agent] Virtio port found: $PORT" > /dev/kmsg 2>/dev/null || true

if command -v python3 >/dev/null 2>&1; then
    if [ -f /mnt/guest/agent.py ]; then
        exec python3 /mnt/guest/agent.py --virtio-port "$PORT"
    elif [ -f /usr/local/bin/agent.py ]; then
        exec python3 /usr/local/bin/agent.py --virtio-port "$PORT"
    fi
fi

exec /usr/local/bin/agent_shell.sh "$PORT"
EOF

  # 4. Agent shell daemon fallback
  cat << 'EOF' > "${TMP_DIR}/agent_shell.sh"
#!/bin/sh
PORT="$1"
[ -z "$PORT" ] && exit 1

echo "[malvim_agent_shell] Initializing on $PORT" > /dev/kmsg 2>/dev/null || true

# Open PORT for read+write on descriptor 3
exec 3<>"$PORT" 2>/dev/null || { echo "[malvim_agent_shell] Failed to open $PORT" > /dev/kmsg 2>/dev/null || true; sleep 1; exit 1; }

NOW=$(date +%s%N 2>/dev/null || echo $(($(date +%s)*1000000000)))
echo "{\"category\":\"system\",\"action\":\"ready\",\"timestamp_ns\":$NOW,\"actor\":{\"pid\":$$,\"exe\":\"/bin/sh\"},\"target\":{\"type\":\"system\"},\"tags\":[\"agent:ready\"],\"severity\":\"info\",\"source\":\"virtio_serial\"}" >&3 2>/dev/null || true

(
    KNOWN_PIDS=""
    while true; do
        for p in /proc/[0-9]*; do
            [ -d "$p" ] || continue
            PID=${p#/proc/}
            [ "$PID" -lt 50 ] 2>/dev/null && continue
            case " $KNOWN_PIDS " in
                *" $PID "*) ;;
                *)
                    KNOWN_PIDS="$KNOWN_PIDS $PID"
                    # Read PPID from stat
                    PPID=0
                    if [ -f "$p/stat" ]; then
                        PPID=$(sed -n 's/.*) [A-Za-z] \([0-9]*\).*/\1/p' "$p/stat" 2>/dev/null || echo 0)
                    fi
                    [ "$PPID" -eq 0 ] 2>/dev/null && [ "$PID" -ne 1 ] && continue
                    [ "$PPID" -eq 2 ] 2>/dev/null && continue

                    COMM=$(cat "$p/comm" 2>/dev/null | tr -d '\n\r' || echo "")
                    # Filter kernel worker threads by comm
                    case "$COMM" in
                        kworker*|ksoftirqd*|rcu_*|migration*|cpuhp*|kthreadd*|idle_inject*) continue ;;
                    esac

                    CMD=$(cat "$p/cmdline" 2>/dev/null | tr '\0' ' ' || echo "")
                    EXE=$(readlink "$p/exe" 2>/dev/null || echo "$COMM")
                    [ -z "$EXE" ] && EXE="$COMM"

                    # Skip if no cmdline and no exe (kernel thread)
                    [ -z "$CMD" ] && [ "$EXE" = "$COMM" ] && [ ! -x "/bin/$COMM" ] && [ ! -x "/sbin/$COMM" ] && [ ! -x "/usr/bin/$COMM" ] && continue

                    # Skip shell itself and launcher
                    [ "$PID" -eq $$ ] 2>/dev/null && continue
                    [ "$COMM" = "sh" ] || [ "$COMM" = "agent_launcher." ] || [ "$COMM" = "agent_shell.sh" ] && continue

                    # Default to clean severity for background daemons; only flag volatile directories
                    SEV="clean"
                    TAGS='["process:spawn"]'
                    case "$EXE" in
                        /tmp/*|/dev/shm/*|/var/tmp/*)
                            SEV="suspicious"
                            TAGS='["process:spawn","staging:tmp"]'
                            ;;
                    esac
                    case "$CMD" in
                        */tmp/*|*/dev/shm/*|*/var/tmp/*)
                            SEV="suspicious"
                            TAGS='["process:spawn","staging:tmp"]'
                            ;;
                    esac

                    T_NS=$(date +%s%N 2>/dev/null || echo $(($(date +%s)*1000000000)))
                    echo "{\"category\":\"process\",\"action\":\"execve\",\"timestamp_ns\":$T_NS,\"actor\":{\"pid\":$PID,\"ppid\":$PPID,\"exe\":\"$EXE\",\"cmdline\":\"$CMD\"},\"target\":{\"type\":\"process\",\"path\":\"$EXE\"},\"tags\":$TAGS,\"severity\":\"$SEV\",\"source\":\"virtio_serial\"}" >&3 2>/dev/null || true
                    ;;
            esac
        done
        sleep 1
    done
) &
MONITOR_PID=$!

while read -r line <&3; do
    case "$line" in
        *'"action":'*'"detonate"'*)
            SAMPLE_NAME=$(echo "$line" | sed -n 's/.*"name"[ ]*:[ ]*"\([^"]*\)".*/\1/p')
            [ -z "$SAMPLE_NAME" ] && SAMPLE_NAME="sample.elf"
            CONTENT=$(echo "$line" | sed -n 's/.*"content"[ ]*:[ ]*"\([^"]*\)".*/\1/p')
            if [ -n "$CONTENT" ]; then
                echo "$CONTENT" | base64 -d > "/tmp/$SAMPLE_NAME" 2>/dev/null
                chmod +x "/tmp/$SAMPLE_NAME"
                T_NS=$(date +%s%N 2>/dev/null || echo $(($(date +%s)*1000000000)))
                echo "{\"category\":\"file\",\"action\":\"write\",\"timestamp_ns\":$T_NS,\"actor\":{\"pid\":$$,\"exe\":\"/bin/sh\"},\"target\":{\"type\":\"file\",\"path\":\"/tmp/$SAMPLE_NAME\"},\"tags\":[\"payload:dropped\"],\"severity\":\"suspicious\",\"source\":\"virtio_serial\"}" >&3 2>/dev/null || true
                
                cd /tmp
                "./$SAMPLE_NAME" >/dev/null 2>&1 &
                SAMPLE_PID=$!
                echo "{\"category\":\"process\",\"action\":\"execve\",\"timestamp_ns\":$T_NS,\"actor\":{\"pid\":$SAMPLE_PID,\"ppid\":$$,\"exe\":\"/tmp/$SAMPLE_NAME\",\"cmdline\":\"./$SAMPLE_NAME\"},\"target\":{\"type\":\"process\",\"path\":\"/tmp/$SAMPLE_NAME\"},\"tags\":[\"sample_root\",\"execution:entry\"],\"severity\":\"malicious\",\"source\":\"virtio_serial\"}" >&3 2>/dev/null || true
            fi
            ;;
        *'"action":'*'"kill"'*)
            KILL_PID=$(echo "$line" | sed -n 's/.*"pid"[ ]*:[ ]*\([0-9]*\).*/\1/p')
            if [ -n "$KILL_PID" ]; then
                kill -9 "$KILL_PID" 2>/dev/null || true
                T_NS=$(date +%s%N 2>/dev/null || echo $(($(date +%s)*1000000000)))
                echo "{\"type\":\"process:exit\",\"category\":\"process\",\"action\":\"exit\",\"timestamp_ns\":$T_NS,\"actor\":{\"pid\":$KILL_PID},\"target\":{\"type\":\"process\",\"details\":{\"status\":\"TERMINATED\"}},\"tags\":[\"process:killed\"],\"severity\":\"info\",\"source\":\"virtio_serial\"}" >&3 2>/dev/null || true
            fi
            ;;
        *'"action":'*'"dump_strings"'*)
            DUMP_PID=$(echo "$line" | sed -n 's/.*"pid"[ ]*:[ ]*\([0-9]*\).*/\1/p')
            if [ -n "$DUMP_PID" ]; then
                STRINGS_JSON="[]"
                if [ -r "/proc/$DUMP_PID/maps" ] && command -v strings >/dev/null 2>&1; then
                    STRINGS_JSON=$(strings -n 4 "/proc/$DUMP_PID/maps" 2>/dev/null | head -n 50 | sed 's/"/\\"/g' | awk '{printf "%s\"%s\"", (NR==1?"":","), $0} END {print ""}')
                    [ -n "$STRINGS_JSON" ] && STRINGS_JSON="[$STRINGS_JSON]" || STRINGS_JSON="[]"
                fi
                T_NS=$(date +%s%N 2>/dev/null || echo $(($(date +%s)*1000000000)))
                echo "{\"type\":\"process:strings\",\"category\":\"process\",\"action\":\"strings\",\"timestamp_ns\":$T_NS,\"actor\":{\"pid\":$DUMP_PID},\"target\":{\"type\":\"memory\",\"strings\":$STRINGS_JSON},\"tags\":[\"memory:strings\"],\"severity\":\"info\",\"source\":\"virtio_serial\"}" >&3 2>/dev/null || true
            fi
            ;;
        *'"action":'*'"fast_forward"'*)
            SEC=$(echo "$line" | sed -n 's/.*"seconds"[ ]*:[ ]*\([0-9]*\).*/\1/p')
            [ -z "$SEC" ] && SEC=60
            killall sleep 2>/dev/null || pkill -9 sleep 2>/dev/null || true
            date -s "@$(($(date +%s) + SEC))" 2>/dev/null || true
            T_NS=$(date +%s%N 2>/dev/null || echo $(($(date +%s)*1000000000)))
            echo "{\"type\":\"system:fast_forward\",\"category\":\"system\",\"action\":\"fast_forward\",\"timestamp_ns\":$T_NS,\"actor\":{\"comm\":\"system\"},\"target\":{\"offset_seconds\":$SEC},\"tags\":[\"sandbox:fast_forward\"],\"severity\":\"info\",\"source\":\"virtio_serial\"}" >&3 2>/dev/null || true
            ;;
        *'"action":'*'"drop_file"'*|*'"action":'*'"inject_file"'*)
            TARGET_PATH=$(echo "$line" | sed -n 's/.*"path"[ ]*:[ ]*"\([^"]*\)".*/\1/p')
            [ -z "$TARGET_PATH" ] && TARGET_PATH="/tmp/injected.bin"
            CONTENT=$(echo "$line" | sed -n 's/.*"content_b64"[ ]*:[ ]*"\([^"]*\)".*/\1/p')
            [ -z "$CONTENT" ] && CONTENT=$(echo "$line" | sed -n 's/.*"content"[ ]*:[ ]*"\([^"]*\)".*/\1/p')
            if [ -n "$CONTENT" ]; then
                mkdir -p "$(dirname "$TARGET_PATH")" 2>/dev/null || true
                echo "$CONTENT" | base64 -d > "$TARGET_PATH" 2>/dev/null
                chmod +x "$TARGET_PATH" 2>/dev/null || true
                T_NS=$(date +%s%N 2>/dev/null || echo $(($(date +%s)*1000000000)))
                echo "{\"type\":\"file:injected\",\"category\":\"file\",\"action\":\"injected\",\"timestamp_ns\":$T_NS,\"actor\":{\"pid\":$$,\"exe\":\"/bin/sh\"},\"target\":{\"type\":\"file\",\"path\":\"$TARGET_PATH\"},\"tags\":[\"file:injected\",\"staging:auxiliary\"],\"severity\":\"info\",\"source\":\"virtio_serial\"}" >&3 2>/dev/null || true
                if echo "$line" | grep -qE '"execute"[ ]*:[ ]*true'; then
                    cd "$(dirname "$TARGET_PATH")" 2>/dev/null || cd /tmp
                    "$TARGET_PATH" >/dev/null 2>&1 &
                    DROP_PID=$!
                    SAMPLE_NAME=$(basename "$TARGET_PATH")
                    echo "{\"category\":\"process\",\"action\":\"execve\",\"timestamp_ns\":$T_NS,\"actor\":{\"pid\":$DROP_PID,\"ppid\":$$,\"exe\":\"$TARGET_PATH\",\"cmdline\":\"$TARGET_PATH\"},\"target\":{\"type\":\"process\",\"path\":\"$TARGET_PATH\"},\"tags\":[\"sample_root\",\"execution:entry\",\"dropped_payload\"],\"severity\":\"malicious\",\"source\":\"virtio_serial\"}" >&3 2>/dev/null || true
                fi
            fi
            ;;
        *'"action":'*'"suspend"'*)
            SUSP_PID=$(echo "$line" | sed -n 's/.*"pid"[ ]*:[ ]*\([0-9]*\).*/\1/p')
            if [ -n "$SUSP_PID" ]; then
                kill -STOP "$SUSP_PID" 2>/dev/null || true
                T_NS=$(date +%s%N 2>/dev/null || echo $(($(date +%s)*1000000000)))
                echo "{\"type\":\"process:suspend\",\"category\":\"process\",\"action\":\"suspend\",\"timestamp_ns\":$T_NS,\"actor\":{\"pid\":$SUSP_PID},\"target\":{\"type\":\"process\",\"details\":{\"signal\":\"SIGSTOP\",\"status\":\"SUSPENDED\"}},\"tags\":[\"process:suspended\",\"analyst:action\"],\"severity\":\"info\",\"source\":\"virtio_serial\"}" >&3 2>/dev/null || true
            fi
            ;;
        *'"action":'*'"resume"'*)
            RES_PID=$(echo "$line" | sed -n 's/.*"pid"[ ]*:[ ]*\([0-9]*\).*/\1/p')
            if [ -n "$RES_PID" ]; then
                kill -CONT "$RES_PID" 2>/dev/null || true
                T_NS=$(date +%s%N 2>/dev/null || echo $(($(date +%s)*1000000000)))
                echo "{\"type\":\"process:resume\",\"category\":\"process\",\"action\":\"resume\",\"timestamp_ns\":$T_NS,\"actor\":{\"pid\":$RES_PID},\"target\":{\"type\":\"process\",\"details\":{\"signal\":\"SIGCONT\",\"status\":\"RUNNING\"}},\"tags\":[\"process:resumed\",\"analyst:action\"],\"severity\":\"info\",\"source\":\"virtio_serial\"}" >&3 2>/dev/null || true
            fi
            ;;
        *'"action":'*'"exec"'*)
            CMD_ID=$(echo "$line" | sed -n 's/.*"cmd_id"[ ]*:[ ]*"\([^"]*\)".*/\1/p')
            CMD_STR=$(echo "$line" | sed -n 's/.*"command"[ ]*:[ ]*"\([^"]*\)".*/\1/p')
            if [ -n "$CMD_STR" ]; then
                OUT_STR=$(/bin/sh -c "$CMD_STR" 2>&1 | head -c 4096 | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\n' ' ')
                RC=$?
                T_NS=$(date +%s%N 2>/dev/null || echo $(($(date +%s)*1000000000)))
                echo "{\"type\":\"system:command_output\",\"category\":\"system\",\"action\":\"command_output\",\"timestamp_ns\":$T_NS,\"actor\":{\"pid\":$$,\"exe\":\"/bin/sh\",\"cmdline\":\"$CMD_STR\"},\"target\":{\"type\":\"system\",\"details\":{\"cmd_id\":\"$CMD_ID\",\"command\":\"$CMD_STR\",\"exit_code\":$RC,\"stdout\":\"$OUT_STR\",\"stderr\":\"\"}},\"severity\":\"info\",\"source\":\"virtio_serial\"}" >&3 2>/dev/null || true
            fi
            ;;
    esac
done

kill $MONITOR_PID 2>/dev/null || true
exec 3>&-
exec 3<&-
EOF

  debugfs -w -R "rm etc/inittab" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "write ${TMP_DIR}/inittab etc/inittab" "${RAW_IMG}" >/dev/null 2>&1
  debugfs -w -R "sif etc/inittab mode 0100644" "${RAW_IMG}" >/dev/null 2>&1

  debugfs -w -R "rm boot/extlinux.conf" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "write ${TMP_DIR}/extlinux.conf boot/extlinux.conf" "${RAW_IMG}" >/dev/null 2>&1
  debugfs -w -R "sif boot/extlinux.conf mode 0100644" "${RAW_IMG}" >/dev/null 2>&1

  debugfs -w -R "rm usr/local/bin/agent.py" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "write ${SCRIPT_DIR}/agent.py usr/local/bin/agent.py" "${RAW_IMG}" >/dev/null 2>&1
  debugfs -w -R "sif usr/local/bin/agent.py mode 0100755" "${RAW_IMG}" >/dev/null 2>&1

  debugfs -w -R "rm usr/local/bin/agent_launcher.sh" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "write ${TMP_DIR}/agent_launcher.sh usr/local/bin/agent_launcher.sh" "${RAW_IMG}" >/dev/null 2>&1
  debugfs -w -R "sif usr/local/bin/agent_launcher.sh mode 0100755" "${RAW_IMG}" >/dev/null 2>&1

  debugfs -w -R "rm usr/local/bin/agent_shell.sh" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "write ${TMP_DIR}/agent_shell.sh usr/local/bin/agent_shell.sh" "${RAW_IMG}" >/dev/null 2>&1
  debugfs -w -R "sif usr/local/bin/agent_shell.sh mode 0100755" "${RAW_IMG}" >/dev/null 2>&1

  printf "PermitRootLogin yes\nPasswordAuthentication yes\nKbdInteractiveAuthentication yes\n" > "${TMP_DIR}/99-openware.conf"
  debugfs -w -R "rm etc/ssh/sshd_config.d/99-openware.conf" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "write ${TMP_DIR}/99-openware.conf etc/ssh/sshd_config.d/99-openware.conf" "${RAW_IMG}" >/dev/null 2>&1
  debugfs -w -R "sif etc/ssh/sshd_config.d/99-openware.conf mode 0100644" "${RAW_IMG}" >/dev/null 2>&1
  debugfs -w -R "symlink etc/runlevels/default/sshd /etc/init.d/sshd" "${RAW_IMG}" >/dev/null 2>&1 || true

  # Inject X11 Openbox GUI desktop configuration for DISPLAY=:0 (VT1)
  cat << 'EOF' > "${TMP_DIR}/dot_xresources"
XTerm*background: #07101c
XTerm*foreground: #e2e8f0
XTerm*cursorColor: #22d3ee
XTerm*faceName: DejaVu Sans Mono
XTerm*faceSize: 10
XTerm*scrollBar: false
EOF
  cat << 'EOF' > "${TMP_DIR}/dot_xinitrc"
#!/bin/sh
export HOME=/root
export DISPLAY=:0
[ -f /root/.Xresources ] && xrdb -merge /root/.Xresources 2>/dev/null || true
xsetroot -solid "#0b1322" -cursor_name left_ptr 2>/dev/null || true
openbox-session &
OB_PID=$!
sleep 0.5
xterm -title "OpenWare Alpine Sandbox Console" -geometry 92x24+28+28 -e /bin/sh -l &
wait $OB_PID
EOF
  cat << 'EOF' > "${TMP_DIR}/openbox_rc.xml"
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
  </applications>
</openbox_config>
EOF
  printf "allowed_users=anybody\nneeds_root_rights=yes\n" > "${TMP_DIR}/Xwrapper.config"

  debugfs -w -R "mkdir root/.config" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "mkdir root/.config/openbox" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "mkdir etc/X11" "${RAW_IMG}" >/dev/null 2>&1 || true

  debugfs -w -R "rm root/.Xresources" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "write ${TMP_DIR}/dot_xresources root/.Xresources" "${RAW_IMG}" >/dev/null 2>&1
  debugfs -w -R "sif root/.Xresources mode 0100644" "${RAW_IMG}" >/dev/null 2>&1

  debugfs -w -R "rm root/.xinitrc" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "write ${TMP_DIR}/dot_xinitrc root/.xinitrc" "${RAW_IMG}" >/dev/null 2>&1
  debugfs -w -R "sif root/.xinitrc mode 0100755" "${RAW_IMG}" >/dev/null 2>&1

  debugfs -w -R "rm root/.config/openbox/rc.xml" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "write ${TMP_DIR}/openbox_rc.xml root/.config/openbox/rc.xml" "${RAW_IMG}" >/dev/null 2>&1
  debugfs -w -R "sif root/.config/openbox/rc.xml mode 0100644" "${RAW_IMG}" >/dev/null 2>&1

  debugfs -w -R "rm etc/X11/Xwrapper.config" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "write ${TMP_DIR}/Xwrapper.config etc/X11/Xwrapper.config" "${RAW_IMG}" >/dev/null 2>&1
  debugfs -w -R "sif etc/X11/Xwrapper.config mode 0100644" "${RAW_IMG}" >/dev/null 2>&1

  # Disable slow cloud-init and chronyd services for sub-2s boot (keep sshd enabled for Direct Access Bridge)
  debugfs -w -R "rm etc/runlevels/default/tiny-cloud-early" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "rm etc/runlevels/default/tiny-cloud-main" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "rm etc/runlevels/default/tiny-cloud-final" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "rm etc/runlevels/boot/tiny-cloud-boot" "${RAW_IMG}" >/dev/null 2>&1 || true
  debugfs -w -R "rm etc/runlevels/default/chronyd" "${RAW_IMG}" >/dev/null 2>&1 || true

  e2fsck -fy "${RAW_IMG}" >/dev/null 2>&1 || true

  qemu-img convert -f raw -O qcow2 -c "${RAW_IMG}" "${IMAGE_PATH}"
  rm -rf "${RAW_IMG}" "${TMP_DIR}"
  echo "[✓] In-guest agent & console configuration successfully injected."
fi

chmod 0444 "${IMAGE_PATH}" || true

echo "=========================================================="
echo " MalVim Base Image Ready: ${IMAGE_PATH}"
echo " File permissions set to read-only (0444)"
echo "=========================================================="
