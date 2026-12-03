#!/bin/sh
# ==============================================================================
# MalVim In-Guest Agent Launcher & VirtIO Forwarder
# ==============================================================================
# Mounts host 9p share, loads MalVim Root CA into guest trust store, locates
# the VirtIO serial communication channel, and launches agent.py.
# ==============================================================================

echo "[malvim_agent] Launcher started (PID $$)..."

# Probe necessary kernel modules
modprobe 9pnet_virtio 9p virtio_console 2>/dev/null || true

# Mount 9p shared folder from host hypervisor with brief non-blocking retry
mkdir -p /mnt/guest 2>/dev/null || true
for i in 1 2 3; do
    if grep -q " /mnt/guest " /proc/mounts 2>/dev/null; then
        break
    fi
    mount -t 9p -o trans=virtio,version=9p2000.L guest_share /mnt/guest 2>/dev/null || true
    if grep -q " /mnt/guest " /proc/mounts 2>/dev/null; then
        echo "[malvim_agent] Successfully mounted 9p guest_share at /mnt/guest"
        break
    fi
    sleep 0.2
done

# Stage and trust MalVim In-Guest Root CA if present in guest share
if [ -f /mnt/guest/ca.crt ]; then
    if [ -d /usr/local/share/ca-certificates ]; then
        cp /mnt/guest/ca.crt /usr/local/share/ca-certificates/malvim-ca.crt 2>/dev/null || true
        update-ca-certificates 2>/dev/null || true
    elif [ -d /etc/ssl/certs ]; then
        cp /mnt/guest/ca.crt /etc/ssl/certs/malvim-ca.pem 2>/dev/null || true
    fi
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

# Locate the VirtIO channel with retry loop
PORT=""
for i in $(seq 1 30); do
    for p in /dev/virtio-ports/malvim.agent /dev/virtio-ports/malvim_agent /dev/vport0p1 /dev/vport1p1 /dev/vport2p1; do
        if [ -e "$p" ]; then
            PORT="$p"
            break 2
        fi
    done
    echo "[malvim_agent] Waiting for virtio port ($i/30)..."
    sleep 1
done

if [ -z "$PORT" ]; then
    echo "[malvim_agent] Error: Virtio port not found after 30s timeout!" >&2
    exit 1
fi

echo "[malvim_agent] Virtio port found: $PORT"

# Launch agent with python3
AGENT_SCRIPT=""
if [ -f /mnt/guest/agent.py ]; then
    AGENT_SCRIPT="/mnt/guest/agent.py"
elif [ -f /usr/local/bin/agent.py ]; then
    AGENT_SCRIPT="/usr/local/bin/agent.py"
fi

if [ -n "$AGENT_SCRIPT" ] && command -v python3 >/dev/null 2>&1; then
    echo "[malvim_agent] Executing: python3 $AGENT_SCRIPT --virtio-port $PORT"
    exec python3 "$AGENT_SCRIPT" --virtio-port "$PORT"
fi

# Fallback: simple shell pipe to virtio port
echo "[malvim_agent] Warning: Running shell fallback pipe"
echo '{"type":"agent:status","data":{"status":"active","runtime":"bash_fallback"}}' > "$PORT" 2>/dev/null || true
tail -f /dev/null
