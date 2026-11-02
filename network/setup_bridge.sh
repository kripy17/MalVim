#!/usr/bin/env bash
# ==============================================================================
# MalVim Air-Gapped Network Bridge Setup Script
# ==============================================================================
# Sets up an isolated Linux bridge (br_malvim) for dynamic malware analysis with
# strictly enforced air-gap containment rules (zero WAN forwarding).
#
# Usage:
#   sudo ./network/setup_bridge.sh [start|stop|status]
# ==============================================================================

set -euo pipefail

BRIDGE_NAME="br_malvim"
GATEWAY_IP="192.168.100.1"
SUBNET_MASK="24"
NETWORK_CIDR="192.168.100.0/24"

action="${1:-start}"

start_bridge() {
    echo "[+] Initializing MalVim air-gapped bridge '${BRIDGE_NAME}'..."

    # Create bridge if not existing
    if ! ip link show "${BRIDGE_NAME}" >/dev/null 2>&1; then
        ip link add name "${BRIDGE_NAME}" type bridge
        ip addr add "${GATEWAY_IP}/${SUBNET_MASK}" dev "${BRIDGE_NAME}"
        ip link set dev "${BRIDGE_NAME}" up
        echo "[+] Bridge ${BRIDGE_NAME} created at ${GATEWAY_IP}/${SUBNET_MASK}."
    else
        echo "[*] Bridge ${BRIDGE_NAME} already exists."
    fi

    # Enforce strict firewall rules: BLOCK ALL FORWARDING from bridge to WAN interfaces
    echo "[+] Applying air-gap iptables firewall rules..."
    iptables -C FORWARD -i "${BRIDGE_NAME}" -j DROP 2>/dev/null || \
        iptables -I FORWARD 1 -i "${BRIDGE_NAME}" -j DROP

    iptables -C FORWARD -o "${BRIDGE_NAME}" -j DROP 2>/dev/null || \
        iptables -I FORWARD 1 -o "${BRIDGE_NAME}" -j DROP

    # Allow local traffic between guest and bridge sinks (DNS, HTTP)
    iptables -C INPUT -i "${BRIDGE_NAME}" -s "${NETWORK_CIDR}" -j ACCEPT 2>/dev/null || \
        iptables -I INPUT 1 -i "${BRIDGE_NAME}" -s "${NETWORK_CIDR}" -j ACCEPT

    echo "[+] MalVim network containment active. Malware CANNOT reach physical WAN."
}

stop_bridge() {
    echo "[+] Tearing down MalVim bridge '${BRIDGE_NAME}'..."
    iptables -D FORWARD -i "${BRIDGE_NAME}" -j DROP 2>/dev/null || true
    iptables -D FORWARD -o "${BRIDGE_NAME}" -j DROP 2>/dev/null || true
    iptables -D INPUT -i "${BRIDGE_NAME}" -s "${NETWORK_CIDR}" -j ACCEPT 2>/dev/null || true

    if ip link show "${BRIDGE_NAME}" >/dev/null 2>&1; then
        ip link set dev "${BRIDGE_NAME}" down
        ip link delete dev "${BRIDGE_NAME}" type bridge
        echo "[+] Bridge ${BRIDGE_NAME} removed."
    fi
}

status_bridge() {
    if ip link show "${BRIDGE_NAME}" >/dev/null 2>&1; then
        echo "[*] Status: ACTIVE"
        ip addr show dev "${BRIDGE_NAME}"
    else
        echo "[*] Status: INACTIVE (QEMU user-mode network restrict=on active)"
    fi
}

case "${action}" in
    start)
        start_bridge
        ;;
    stop)
        stop_bridge
        ;;
    status)
        status_bridge
        ;;
    *)
        echo "Usage: $0 [start|stop|status]"
        exit 1
        ;;
esac
