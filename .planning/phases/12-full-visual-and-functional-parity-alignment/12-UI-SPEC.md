---
phase: "12"
slug: "full-visual-and-functional-parity-alignment"
status: approved
shadcn_initialized: false
preset: none
created: "2026-11-08"
---

# Phase 12 — UI Design Contract: Full Visual & Functional Parity

> Visual and interaction contract for OpenWare frontend alignment. Reference standard: `experiments/anyrun_recreation/anyrun_full_clone.html`.

---

## Design System

| Property | Value |
|----------|-------|
| Tool | none (Clean-Room Tailwind CSS + Lucide React) |
| Preset | not applicable |
| Component library | none (Native React 18 + Tailwind + Lucide) |
| Icon library | lucide-react@0.468.0 |
| Font (Sans) | `-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif` |
| Font (Mono) | `"SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace` |

---

## Component Inventory

> Pre-existing production components verified in OpenWare.

Enumerated by `find src -name "*.tsx"` — 24 components — malvim-frontend@0.1.0 — 2026-11-08.

| Component | Import path | Notes |
|-----------|-------------|-------|
| NavigationRail | `src/components/navigation/NavigationRail.tsx` | Route-aware auto-collapsing rail (56px / 210px) |
| AnalystCockpit | `src/deck/AnalystCockpit.tsx` | Main split workspace (52% left / 48% right) |
| VncDeck | `src/deck/left/VncDeck.tsx` | VM viewport canvas with status pill and action strip |
| CockpitTelemetryDeck | `src/deck/left/CockpitTelemetryDeck.tsx` | Lower-left horizontal tabbed deck (NETWORK, FILES, DEBUG) |
| CausalityDeck | `src/deck/right/CausalityDeck.tsx` | Compact 32px tab strip (.proc-tab-bar) & causality DAG |
| ProcessTreeDag | `src/deck/right/ProcessTreeDag.tsx` | Compact 26px tree rows with PID badges and metrics |
| ProcessDetailsDrawer | `src/deck/right/ProcessDetailsDrawer.tsx` | 360px drawer with circular score gauge, triggers & breadcrumbs |
| ScoreProvenancePopover | `src/deck/topbar/ScoreProvenancePopover.tsx` | Itemized mathematical threat score provenance ledger |
| ExportReportModal | `src/components/modals/ExportReportModal.tsx` | Multi-format forensic export modal (PDF, JSON, PCAP, DMP) |
| MitreMatrixModal | `src/components/modals/MitreMatrixModal.tsx` | 12-tactic ATT&CK matrix modal with technique metrics |
| IocModal | `src/components/modals/IocModal.tsx` | 33-item IOC indicators modal with CSV export |
| DownloadSampleModal | `src/components/modals/DownloadSampleModal.tsx` | Encrypted malware sample download with password confirmation |
| RestartTaskModal | `src/components/modals/RestartTaskModal.tsx` | Clean VM environment picker and detonation timeout slider |
| LicenseInfoModal | `src/components/modals/LicenseInfoModal.tsx` | Hypervisor telemetry and license status dialog |
| AdvancedProcessModal | `src/components/modals/AdvancedProcessModal.tsx` | Detailed process execution timeline and forensic metadata |
| WelcomeView | `src/views/WelcomeView.tsx` | Full-width readiness matrix and live telemetry feed |
| VaultView | `src/views/VaultView.tsx` | Historical detonations with desktop snapshot thumbnails |
| ReportView | `src/views/ReportView.tsx` | Full-width executive forensic dossier |
| CyberChefView | `src/views/CyberChefView.tsx` | 4-column deobfuscation studio with client-side engine |

---

## Spacing Scale

Declared values (multiples of 4, with 8-point base scale):

| Token | Value | Usage |
|-------|-------|-------|
| xs | 4px | Icon gaps, tree indent padding, pill margins |
| sm | 8px | Button padding, list row spacing, input padding |
| md | 16px | Table cell padding, card inner margins, header padding |
| lg | 24px | Process Details Drawer right margin, section breaks |
| xl | 32px | Tab bar height, navigation item gaps |
| 2xl | 48px | Drawer max heights, modal margins |
| 3xl | 56px | Collapsed Navigation Rail width |

Exceptions:
- Navigation Rail collapsed width: 56px
- Navigation Rail expanded width: 210px
- Compact Process Tree row height: 26px
- Causality Deck tab strip height: 32px
- Cockpit Persistent Bottom Bar height: 28px (h-7)

---

## Typography

| Role | Size | Weight | Line Height |
|------|------|--------|-------------|
| Body | 12.5px | Regular (400) | 1.5 |
| Label / Pill | 10px / 11px | SemiBold (600) / Bold (700) | 1.2 |
| Heading | 14px / 16px | Bold (700) | 1.2 |
| Display / Gauge | 28px | ExtraBold (900) | 1.0 |

---

## Color

60-30-10 Dark Forensic Palette:

| Role | Value | Usage |
|------|-------|-------|
| Dominant (60%) | `#040810` / `#071320` | Root workspace, desktop canvas, panel backdrops |
| Secondary (30%) | `#091a2b` / `#0d2238` / `#143554` | Navigation rail, cards, tables, modal dialogs, borders |
| Accent (10%) | `#00b4d8` | Action buttons, primary tabs, active lineage, score tags |
| Destructive | `#e74c3c` | Threat 100/100, ransomware tags, kill process buttons |
| Warning | `#f1c40f` / `#f39c12` | Suspicious threats (30–69), honeytoken triggers |
| Safe / Healthy | `#2ecc71` / `#00d68f` | Benign execution, KVM hypervisor ready indicators |

Accent reserved for:
- New Analysis primary CTA button
- Active navigation item border and icon highlight
- Selected tree row border glow
- Selected ATT&CK technique highlight card
- Copy button highlights and active tab underlines

---

## Copywriting Contract

| Element | Copy |
|---------|------|
| Primary CTA | "New Analysis" (Launch detonation modal) |
| Empty state heading | "Zero threat score points allocated." |
| Empty state body | "Benign execution baseline. No suspicious behaviors intercepted." |
| Error state | "MicroVM session disconnected. Reconnecting VirtIO netlink stream..." |
| Destructive confirmation | "Terminate Analysis: Immediately wipe microVM overlay and release hypervisor lock." |
| Malware Warning | "WARNING: This download contains active, live malicious software. Only execute within an isolated sandbox." |
| Sample Password | "Archive Encryption Password: infected" |

---

## UI Considerations

Applicable state considerations resolved: 5 covered, 0 backstop, 0 unresolved.

| Category | Element(s) | Status | Resolution / Reason |
|----------|------------|--------|---------------------|
| Empty | Process Tree / Events | ✅ covered | Fallback to standby demonstration baseline when session is inactive |
| Long-text | Command Line Box | ✅ covered | Break-all and select-all with clean scrollbar in Process Details Drawer |
| Overflow | Action Buttons Group | ✅ covered | Flex-nowrap with horizontal scrollbar prevention at 48% right deck split |
| Popover | Score Provenance | ✅ covered | createPortal to document.body, Escape key listener, backdrop click close |
| Modal | 7 Interactive Modals | ✅ covered | createPortal to document.body with z-[1000] and backdrop-blur-sm |

---

## Registry Safety

| Registry | Blocks Used | Safety Gate |
|----------|-------------|-------------|
| none | none | not required (clean-room internal components) |

---

## Checker Sign-Off

- [x] Dimension 1 Copywriting: PASS
- [x] Dimension 2 Visuals: PASS
- [x] Dimension 3 Color: PASS
- [x] Dimension 4 Typography: PASS
- [x] Dimension 5 Spacing: PASS
- [x] Dimension 6 Registry Safety: PASS
- [x] Dimension 7 Inventory Provenance: PASS

**Approval:** approved 2026-11-08
