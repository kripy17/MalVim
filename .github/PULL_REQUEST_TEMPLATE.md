## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature / analyzer / UI capability
- [ ] Security or air-gap hardening
- [ ] Documentation / CI / packaging

## Verification Checklist

- [ ] `PYTHONPATH=backend .venv/bin/pytest backend/tests -q` passed after final edit
- [ ] `npm --prefix frontend run build` passed (`0` TypeScript / Vite errors)
- [ ] Golden guest images (`guest/images/*.qcow2`) remain read-only (`0444`) and untracked
- [ ] Live QEMU / Playwright E2E check run (if touching guest agent, VNC, network sinks, or UI)
- [ ] Documentation / `README.md` / `ARCHITECTURE.md` updated if behavior changed
