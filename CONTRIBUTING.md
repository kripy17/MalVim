# Contributing to MalVim (OpenWare)

Thank you for contributing to **MalVim**! Whether you are fixing hypervisor race conditions, adding static/memory decoders, polishing the React Analyst Cockpit, or improving documentation, this guide walks through setting up a safe local workspace and submitting clean pull requests.

---

## Architecture Overview

```text
MalVim/
├── backend/              # FastAPI API gateway, QEMU/KVM SessionManager, Ghost C2 / MITM, analyzers
│   └── tests/            # Pytest unit & integration suite
├── frontend/             # React 19 + TypeScript + Tailwind v4 + noVNC + vendored GCHQ CyberChef
├── guest/                # In-guest VirtIO/Netlink agent & reproducible Alpine/Ubuntu image builders
├── deploy/               # Systemd, Nginx SSE/WebSocket reverse proxy, & production Docker setup
├── scripts/              # Dev launcher, malvim CLI, host doctor & Playwright E2E scripts
└── docs/                 # Architecture internals & UI screenshots
```

---

## Local Development Setup

### 1. Host Prerequisites (Linux)

- Python 3.12+ and Node.js 20+
- KVM access (`/dev/kvm` readable/writable by your user: `sudo usermod -aG kvm $USER`)
- System packages:
  ```bash
  sudo apt-get update && sudo apt-get install -y \
    qemu-system-x86 qemu-utils socat genisoimage e2fsprogs tcpdump tesseract-ocr
  ```

### 2. Install Dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

npm --prefix frontend ci
```

### 3. Build Guest Images

Never commit `.qcow2` disks or `.iso` seeds (already ignored by `.gitignore`). Generate local golden images:

```bash
./guest/build_image.sh            # Builds Alpine Linux X11 + Openbox + Chromium base_linux.qcow2 (0444)
./guest/build_ubuntu.sh --build   # Optional: Ubuntu 24.04 + surf WebKitGTK base_ubuntu.qcow2 (0444)
python guest/make_cidata_iso.py   # Builds cidata_ubuntu.iso
```

Check host readiness:

```bash
PYTHONPATH=backend .venv/bin/python -m app.cli.doctor --json
```

### 4. Start Workbench

```bash
./scripts/dev.sh         # FastAPI (:8000 reload) + Vite dev server (:5173)
./scripts/dev.sh --prod  # Builds frontend/dist and serves unified standalone gateway (:8000)
```

---

## Development Rules & Safety Guardrails

1. **Preserve Golden Images (`0444`)**: Every VM session boots on a temporary copy-on-write (COW) qcow2 overlay. Keep `guest/images/*.qcow2` read-only (`0444`) outside explicit image rebuilds.
2. **Maintain Air-Gap Defaults**: Never weaken SLIRP `restrict=on` defaults, RBAC routers (`Depends(require_analyst)` / `Depends(require_admin)`), or fail-closed `MALVIM_ALLOW_CONTROLLED_EGRESS=0` checks.
3. **Never Commit Secrets or Generated State**: Keep `.env`, `*.db`, `guest/ca.crt`, and `~/.malvim/secrets.env` untracked.
4. **No Stubs or Unverified Edits**: Run all tests and the production frontend build after your final change.

---

## Verification Checklist Before Opening a PR

```bash
# 1. Backend tests (uses test bypass when verifying auth-exempt test helpers)
PYTHONPATH=backend .venv/bin/pytest backend/tests -q

# 2. Frontend TypeScript typecheck + Vite bundle
npm --prefix frontend run build

# 3. Smoke check CLI
PYTHONPATH=backend .venv/bin/python -m app.cli.doctor --json
```

If you modified UI components, guest scripts, or VNC/networking behavior, run the relevant Playwright + QEMU script in `scripts/` against a local isolated server and attach a brief summary of verified output in your PR description.

---

## Commit Style

We follow Conventional Commits:
- `feat(scope): ...`
- `fix(scope): ...`
- `docs(scope): ...`
- `test(scope): ...`
- `chore(scope): ...`
