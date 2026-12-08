#!/bin/bash
# OpenWare (MalVim) Production Appliance Container Entrypoint
set -e

echo "[*] Initializing OpenWare Single-Port Appliance..."

# Ensure guest and storage directories exist
mkdir -p /app/data /tmp/malvim/sessions /app/guest/images

# Check /dev/kvm accessibility
if [ -e /dev/kvm ]; then
    echo "[+] Hardware virtualization (/dev/kvm) detected and mounted."
else
    echo "[!] Warning: /dev/kvm not found. Micro-VMs will run in TCG emulation fallback mode."
fi

# Start Nginx Reverse Proxy in the background
echo "[*] Launching Nginx single-port gateway on port 80..."
nginx

# Start FastAPI Uvicorn ASGI Server (single worker: SessionManager, QMP sockets, and ports are in-process)
echo "[*] Launching Uvicorn backend on 127.0.0.1:8000 (single worker)..."
export PYTHONPATH=/app/backend:/app
cd /app/backend
exec uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
