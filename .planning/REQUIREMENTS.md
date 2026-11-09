# Requirements: OpenWare Milestone v1.1 UI Parity

**Defined:** 2026-11-08  
**Core Value:** 100% authentic local malware execution and forensic telemetry with 1:1 visual parity to `experiments/anyrun_recreation/anyrun_full_clone.html`.

## Milestone v1.1 Requirements

### 1. Navigation & Shell Layout
- [ ] **SHELL-01**: Route-aware Navigation Rail collapses to 56px on `/sandbox`, `/vault`, `/tools/cyberchef` and expands to 210px on `/welcome`, `/report`.
- [ ] **SHELL-02**: Persistent Cockpit Bottom Bar with clickable `SYS` license modal and Threat Provenance popover.

### 2. Welcome View (`/welcome`)
- [ ] **WEL-01**: MicroVM Readiness Matrix displays Linux Alpine, Ubuntu, and Windows 10/11 hypervisor status.
- [ ] **WEL-02**: World Map SVG / cyber grid backdrop with live telemetry counter strip.
- [ ] **WEL-03**: Drag-and-drop sample detonation upload card with configuration presets.

### 3. Threat Vault View (`/vault`)
- [ ] **VAULT-01**: Submissions table with desktop snapshot preview thumbnails.
- [ ] **VAULT-02**: Hover preview popovers showing rendered detonation desktop screen.
- [ ] **VAULT-03**: Filter tabs (All, Malicious, Suspicious, Benign) and quick search.

### 4. Interactive Cockpit View (`/sandbox`)
- [ ] **COCKPIT-01**: Dual-deck resizable splitter (left 52% / right 48%) without horizontal overflow.
- [ ] **COCKPIT-02**: 6 header action buttons sit horizontally on a single line (`flex-nowrap`).
- [ ] **COCKPIT-03**: Lower-left horizontal telemetry deck (NETWORK HTTP/DNS, DROPPED FILES, DEBUG LOGS).
- [ ] **COCKPIT-04**: Compact 26px process tree rows (`.tree-row`, `.tree-pid-badge`, `.tree-proc-name`, `.tree-counters`).
- [ ] **COCKPIT-05**: Process Details Drawer with score gauge (right margin >= 24px) and trigger breakdown.
- [ ] **COCKPIT-06**: All 7 interactive modals wired and functional (`ExportReportModal`, `MitreMatrixModal`, `IocModal`, `DownloadSampleModal`, `RestartTaskModal`, `LicenseInfoModal`, `AdvancedProcessModal`).

### 5. CyberChef Studio View (`/tools/cyberchef`)
- [ ] **CHEF-01**: 4-column studio layout (Operations, Recipe, Input, Output).
- [ ] **CHEF-02**: In-flight payload injection from Process Details Drawer ("Send to CyberChef").
- [ ] **CHEF-03**: Zero WebSocket interruption when navigating to and from the studio.

### 6. Forensic Dossier Report View (`/report`)
- [ ] **REP-01**: Dark forensic dossier header with authentic sample metadata and sha256 hashes.
- [ ] **REP-02**: Mathematical score breakdown (100/100 Malicious) with itemized provenance.
- [ ] **REP-03**: ATT&CK technique matrix and network IOC export table.

## Traceability Matrix

| Requirement | Phase | Status |
|-------------|-------|--------|
| SHELL-01, SHELL-02 | Phase 12 | Validated |
| WEL-01, WEL-02, WEL-03 | Phase 12 | Validated |
| VAULT-01, VAULT-02, VAULT-03 | Phase 12 | Validated |
| COCKPIT-01..COCKPIT-06 | Phase 12 | Validated |
| CHEF-01, CHEF-02, CHEF-03 | Phase 12 | Validated |
| REP-01, REP-02, REP-03 | Phase 12 | Validated |
