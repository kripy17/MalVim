#!/usr/bin/env bash
# ==============================================================================
# MalVim In-Guest Agent Launcher & VirtIO Forwarder
# ==============================================================================
# Mounts host 9p share, loads MalVim Root CA into guest trust store, locates
# the VirtIO serial communication channel, and launches agent.py.
# ==============================================================================

set -e

# Mount 9p shared folder from host hypervisor if not already mounted
modprobe 9pnet_virtio 9p 2>/dev/null || true
mkdir -p /mnt/guest 2>/dev/null || true
if ! mountpoint -q /mnt/guest 2>/dev/null; then
    mount -t 9p -o trans=virtio,version=9p2000.L guest_share /mnt/guest 2>/dev/null || true
fi

# Stage and trust MalVim In-Guest Root CA if present in guest share
if [ -f /mnt/guest/ca.crt ]; then
    if [ -d /usr/local/share/ca-certificates ]; then
        cp /mnt/guest/ca.crt /usr/local/share/ca-certificates/malvim-ca.crt 2>/dev/null || true
        update-ca-certificates 2>/dev/null || true
    elif [ -d /etc/ssl/certs ]; then
        cp /mnt/guest/ca.crt /etc/ssl/certs/malvim-ca.pem 2>/dev/null || true
    fi
fi

# Locate the VirtIO channel
PORT=""
for p in /dev/virtio-ports/malvim.agent /dev/virtio-ports/malvim_agent /dev/vport0p1 /dev/vport1p1 /dev/vport2p1; do
    if [ -e "$p" ]; then
        PORT="$p"
        break
    fi
done

if [ -z "$PORT" ]; then
    echo "[malvim_agent] Waiting for virtio port..." > /dev/kmsg 2>/dev/null || true
    sleep 1
    exit 0
fi

echo "[malvim_agent] Virtio port found: $PORT" > /dev/kmsg 2>/dev/null || true

# Launch agent with python3 if present
if command -v python3 >/dev/null 2>&1; then
    if [ -f /mnt/guest/agent.py ]; then
        exec python3 /mnt/guest/agent.py --virtio-port "$PORT"
    elif [ -f /usr/local/bin/agent.py ]; then
        exec python3 /usr/local/bin/agent.py --virtio-port "$PORT"
    fi
fi

# Fallback: simple shell pipe to virtio port
echo '{"type":"agent:status","data":{"status":"active","runtime":"bash_fallback"}}' > "$PORT" 2>/dev/null || true
tail -f /dev/null
