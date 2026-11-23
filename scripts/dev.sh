#!/usr/bin/env bash
# ==============================================================================
# MalVim Unified Local Development Launcher
# ==============================================================================
# Concurrently launches:
# 1. FastAPI REST, SSE, and WebSocket Backend (port 8000)
# 2. React 19 + Vite + Tailwind v4 Dual-Deck Frontend (port 5173)
# Cleanly traps SIGINT/SIGTERM to terminate both processes with zero orphaned PIDs.
# ==============================================================================

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

VENV_PYTHON="${ROOT_DIR}/.venv/bin/python"
if [[ ! -x "${VENV_PYTHON}" ]]; then
    VENV_PYTHON="python3"
fi

MODE="${1:-dev}"

if [[ "${MODE}" == "--prod" || "${MODE}" == "prod" ]]; then
    echo -e "\033[1;36m[+] Building OpenWare production bundle...\033[0m"
    npm --prefix frontend run build
    if [[ ! -f "frontend/dist/index.html" ]]; then
        echo -e "\033[1;31m[!] Build failed: frontend/dist/index.html missing\033[0m"
        exit 1
    fi
    echo -e "\033[1;32m[+] Launching Air-Gapped Standalone Production Gateway on http://127.0.0.1:8000\033[0m"
    echo -e "    - Analyst Cockpit & Vault: \033[4;36mhttp://127.0.0.1:8000\033[0m"
    echo -e "    - REST API Docs:           \033[4;36mhttp://127.0.0.1:8000/docs\033[0m"
    echo -e "    - Press Ctrl+C to stop.\n"

    URL="http://127.0.0.1:8000"
    if [[ "${HEADLESS:-0}" != "1" && -n "${DISPLAY:-}" ]]; then
        if command -v xdg-open &>/dev/null; then
            (sleep 1 && xdg-open "${URL}") &>/dev/null &
        elif command -v open &>/dev/null; then
            (sleep 1 && open "${URL}") &>/dev/null &
        fi
    fi

    export PYTHONPATH="${ROOT_DIR}:${ROOT_DIR}/backend:${PYTHONPATH:-}"
    exec "${VENV_PYTHON}" -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
fi

echo -e "\033[1;36m[+] Starting MalVim Dynamic Malware Analysis Workbench (Dev Mode)...\033[0m"

# Trap signals for graceful shutdown
cleanup() {
    echo -e "\n\033[1;33m[*] Stopping MalVim backend and frontend services...\033[0m"
    if [[ -n "${BACKEND_PID:-}" ]] && kill -0 "${BACKEND_PID}" 2>/dev/null; then
        kill -TERM "${BACKEND_PID}" 2>/dev/null || true
    fi
    if [[ -n "${FRONTEND_PID:-}" ]] && kill -0 "${FRONTEND_PID}" 2>/dev/null; then
        kill -TERM "${FRONTEND_PID}" 2>/dev/null || true
    fi
    wait 2>/dev/null || true
    echo -e "\033[1;32m[+] All MalVim services terminated cleanly.\033[0m"
    exit 0
}

trap cleanup SIGINT SIGTERM EXIT

# 1. Launch FastAPI Backend
echo -e "\033[1;34m[+] Launching FastAPI Telemetry Gateway on http://127.0.0.1:8000\033[0m"
PYTHONPATH="${ROOT_DIR}/backend:${ROOT_DIR}:${PYTHONPATH:-}" "${VENV_PYTHON}" -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload &
BACKEND_PID=$!

# Give backend a moment to bind
sleep 1

# 2. Launch Vite Frontend
echo -e "\033[1;35m[+] Launching Vite Analyst Cockpit on http://localhost:5173\033[0m"
npm --prefix frontend run dev &
FRONTEND_PID=$!

echo -e "\033[1;32m[✓] MalVim Workbench is LIVE!\033[0m"
echo -e "    - Analyst Cockpit: \033[4;36mhttp://localhost:5173\033[0m"
echo -e "    - REST API Docs:   \033[4;36mhttp://127.0.0.1:8000/docs\033[0m"
echo -e "    - Press Ctrl+C to stop all services.\n"

# 3. Auto-launch default browser
sleep 1.5
URL="http://localhost:5173"
echo -e "\033[1;32m[+] Opening MalVim in browser: ${URL}\033[0m"
if command -v xdg-open &>/dev/null; then
    xdg-open "${URL}" &>/dev/null &
elif command -v open &>/dev/null; then
    open "${URL}" &>/dev/null &
fi

# Wait on background tasks
wait
