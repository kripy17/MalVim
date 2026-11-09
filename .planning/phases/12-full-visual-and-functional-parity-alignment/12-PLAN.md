---
phase: "12"
slug: "full-visual-and-functional-parity-alignment"
status: planned
created: "2026-11-08"
waves: 4
---

# Phase 12 Plan — Full Visual & Functional Parity Alignment

> Plan to achieve complete visual parity across OpenWare's 5 core views (`/welcome`, `/vault`, `/sandbox`, `/report`, `/tools/cyberchef`) against the reference prototype `experiments/anyrun_recreation/anyrun_full_clone.html`.

## Waves Breakdown

### Wave 1: Shell & Persistent Bottom Bar (SHELL-01, SHELL-02)
- [x] Route-aware auto-collapsing Navigation Rail (56px on sandbox/vault/tools, 210px on welcome/report).
- [x] Persistent Cockpit Bottom Bar with SYS license dialog and Threat Provenance popover.
- [x] Verification via Playwright: `test_phase11d_verification.js`.

### Wave 2: Cockpit Dual-Deck & Modal Dialog Suite (COCKPIT-01..COCKPIT-06)
- [x] 52%/48% splitter ratio with single-line action buttons (`flex-nowrap`).
- [x] Compact 26px process tree rows (`.tree-row`, `.tree-counters`).
- [x] Process Details Drawer layout (height 360px, bottom 28px) with score gauge (right margin >= 24px).
- [x] 7 interactive modals wired (`ExportReportModal`, `MitreMatrixModal`, `IocModal`, `DownloadSampleModal`, `RestartTaskModal`, `LicenseInfoModal`, `AdvancedProcessModal`).
- [x] Verification via Playwright: `test_phase11e_modals_verification.js`.

### Wave 3: Welcome, Vault, Report, and CyberChef Views Polish (WEL, VAULT, CHEF, REP)
- [x] WelcomeView: Hypervisor readiness matrix, SVG world map backdrop, live telemetry feed.
- [x] VaultView: Desktop snapshot thumbnails with hover preview tooltip.
- [x] CyberChefView: 4-column studio layout with stager payload handoff.
- [x] ReportView: Mathematical score breakdown and ATT&CK matrix visualization.
- [x] Verification via Playwright: `test_openware_react_production.js`, `test_phase11b_verification.js`.

### Wave 4: 6-Pillar UI Review and Comprehensive Parity Audit
- [ ] Visual inspection and verification across all 6 visual pillars (Color, Typography, Spacing, Hierarchy, Interaction, Fidelity).
- [ ] Automated regression check of 181 backend tests and production build.
- [ ] Generation of `UI-REVIEW.md` with final score.
