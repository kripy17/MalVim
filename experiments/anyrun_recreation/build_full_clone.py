#!/usr/bin/env python3
"""
Comprehensive Builder for anyrun_full_clone.html
Incorporates all forensic details:
- Extreme left workspace switcher dock (32px)
- 14 full production submissions rows + interactive filter popover
- 16-node hierarchical process tree with interactive selection and live drawer binding
- 4 full network tabs: HTTP Requests, Connections, DNS, Network Threats
- Interactive Detonation modal: collapsible OS accordion, live duration slider, Simple/Pro mode switch
- Real Windows 10 desktop icons, Notepad titlebar controls, and taskbar context menu
"""

HTML_CONTENT = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>ANY.RUN - Interactive Malware Hunting Sandbox</title>
  <style>
    :root {
      --ar-bg-shell: #0a1929;
      --ar-bg-dock: #050e18;
      --ar-bg-nav: #081624;
      --ar-bg-deck: #0e2438;
      --ar-bg-surface: #112235;
      --ar-bg-card: #162a42;
      --ar-bg-row: #182e47;
      --ar-bg-row-hover: #203c5d;
      --ar-border: #1c3d5d;
      --ar-border-light: rgba(255, 255, 255, 0.08);
      --ar-cyan: #00a2e8;
      --ar-cyan-glow: #00b0f0;
      --ar-teal: #00b894;
      --ar-green: #00d68f;
      --ar-red: #e74c3c;
      --ar-orange: #e67e22;
      --ar-yellow: #f1c40f;
      --ar-text-primary: #ffffff;
      --ar-text-secondary: #c4d7e6;
      --ar-text-muted: #7193b2;
      --ar-text-dim: #507191;
      --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      --font-mono: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
    }

    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }

    body {
      font-family: var(--font-sans);
      background-color: var(--ar-bg-shell);
      color: var(--ar-text-secondary);
      height: 100vh;
      width: 100vw;
      overflow: hidden;
      display: flex;
      user-select: none;
    }

    /* ========================================================
       0. FAR-LEFT WORKSPACE SWITCHER DOCK (32px)
       ======================================================== */
    .ar-dock {
      width: 34px;
      height: 100vh;
      background: var(--ar-bg-dock);
      border-right: 1px solid rgba(255, 255, 255, 0.05);
      display: flex;
      flex-direction: column;
      align-items: center;
      padding: 12px 0;
      gap: 10px;
      flex-shrink: 0;
      z-index: 60;
    }

    .dock-avatar {
      width: 24px;
      height: 24px;
      border-radius: 50%;
      background: #00a2e8;
      color: #fff;
      font-size: 10px;
      font-weight: 800;
      display: flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      box-shadow: 0 0 8px rgba(0, 162, 232, 0.4);
      position: relative;
    }

    .dock-avatar.active::before {
      content: '';
      position: absolute;
      left: -5px;
      top: 6px;
      bottom: 6px;
      width: 3px;
      background: #00a2e8;
      border-radius: 0 2px 2px 0;
    }

    .dock-avatar.secondary {
      background: #143554;
      color: #79a6cb;
      box-shadow: none;
    }

    .dock-avatar.secondary:hover {
      background: #1e4b75;
      color: #fff;
    }

    .dock-plus-btn {
      width: 22px;
      height: 22px;
      border-radius: 50%;
      border: 1px dashed #30587d;
      color: #507b9e;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 12px;
      cursor: pointer;
      transition: all 0.15s;
    }

    .dock-plus-btn:hover {
      border-color: #00a2e8;
      color: #00a2e8;
    }

    /* ========================================================
       1. MAIN LEFT NAVIGATION RAIL (210px expanded / 56px collapsed)
       ======================================================== */
    .ar-rail {
      width: 210px;
      height: 100vh;
      background: var(--ar-bg-nav);
      border-right: 1px solid var(--ar-border-light);
      display: flex;
      flex-direction: column;
      flex-shrink: 0;
      transition: width 0.2s cubic-bezier(0.4, 0, 0.2, 1);
      z-index: 50;
      position: relative;
    }

    .ar-rail.collapsed {
      width: 56px;
    }

    .rail-header {
      padding: 14px 14px 10px 14px;
      display: flex;
      align-items: center;
      gap: 10px;
      cursor: pointer;
    }

    .ar-logo-mark {
      width: 28px;
      height: 28px;
      flex-shrink: 0;
    }

    .ar-logo-text {
      font-size: 17px;
      font-weight: 800;
      letter-spacing: 0.5px;
      color: #fff;
      display: flex;
      align-items: center;
      gap: 4px;
      white-space: nowrap;
    }

    .ar-rail.collapsed .ar-logo-text {
      display: none;
    }

    .rail-btn-wrap {
      padding: 10px 14px 16px 14px;
    }

    .ar-new-task-btn {
      width: 100%;
      height: 38px;
      background: var(--ar-cyan);
      border: none;
      border-radius: 4px;
      color: #fff;
      font-weight: 700;
      font-size: 13px;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      cursor: pointer;
      box-shadow: 0 2px 8px rgba(0, 162, 232, 0.35);
      transition: background 0.15s;
    }

    .ar-new-task-btn:hover {
      background: #00b4ff;
    }

    .ar-rail.collapsed .ar-new-task-btn {
      width: 38px;
      height: 38px;
      padding: 0;
      margin: 0 auto;
    }

    .ar-rail.collapsed .ar-new-task-btn span {
      display: none;
    }

    .rail-menu-list {
      flex: 1;
      display: flex;
      flex-direction: column;
      gap: 2px;
      padding: 0 8px;
      overflow-y: auto;
    }

    .ar-nav-item {
      display: flex;
      align-items: center;
      gap: 12px;
      padding: 9px 12px;
      border-radius: 4px;
      color: var(--ar-text-secondary);
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
      text-decoration: none;
      transition: background 0.15s, color 0.15s;
      white-space: nowrap;
    }

    .ar-nav-item:hover {
      background: rgba(255, 255, 255, 0.05);
      color: #fff;
    }

    .ar-nav-item.active {
      background: rgba(0, 162, 232, 0.15);
      color: var(--ar-cyan-glow);
      font-weight: 600;
    }

    .ar-nav-item svg {
      width: 18px;
      height: 18px;
      flex-shrink: 0;
      stroke-width: 1.8;
    }

    .ar-rail.collapsed .ar-nav-item span {
      display: none;
    }

    .ar-rail.collapsed .ar-nav-item {
      justify-content: center;
      padding: 10px 0;
    }

    .rail-footer-list {
      padding: 10px 8px;
      border-top: 1px solid var(--ar-border-light);
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    /* ========================================================
       MAIN CONTENT VIEWPORT
       ======================================================== */
    .ar-workspace {
      flex: 1;
      height: 100vh;
      position: relative;
      overflow: hidden;
      display: flex;
      flex-direction: column;
    }

    .ar-page {
      display: none !important;
      flex: 1;
      width: 100%;
      height: 100%;
      overflow: hidden;
      flex-direction: column;
    }

    .ar-page.active {
      display: flex !important;
    }

    /* ========================================================
       PAGE 1: WELCOME SCREEN (1:1 with user_live_anyrun_dashboard.png)
       ======================================================== */
    .welcome-screen {
      position: relative;
      overflow-y: auto;
      padding: 40px 60px;
      background: radial-gradient(circle at 50% 40%, #0d2742 0%, #081a2e 60%, #051322 100%);
      display: flex;
      flex-direction: column;
      align-items: center;
    }

    .welcome-screen::before {
      content: '';
      position: absolute;
      top: 0;
      left: 0;
      right: 0;
      bottom: 0;
      background: url('world_map.svg') no-repeat center 35%;
      background-size: 85% auto;
      pointer-events: none;
      opacity: 0.9;
      z-index: 1;
    }

    .welcome-center-box {
      max-width: 1120px;
      width: 100%;
      position: relative;
      z-index: 2;
      display: flex;
      flex-direction: column;
      gap: 28px;
      margin-top: 20px;
    }

    .welcome-header h1 {
      font-size: 30px;
      font-weight: 700;
      color: #fff;
      margin-bottom: 8px;
      letter-spacing: -0.3px;
    }

    .welcome-header p {
      font-size: 14px;
      color: #79a6cb;
      font-weight: 400;
    }

    .section-label-row {
      display: flex;
      gap: 20px;
      margin-bottom: 10px;
      font-size: 13px;
      font-weight: 600;
      color: #fff;
    }

    .section-label-left { flex: 2; }
    .section-label-right {
      flex: 1;
      display: flex;
      align-items: center;
      gap: 6px;
    }

    .beta-badge-gold {
      background: #f1c40f;
      color: #0b1d30;
      font-size: 10px;
      font-weight: 800;
      padding: 1px 5px;
      border-radius: 3px;
      text-transform: lowercase;
    }

    .action-cards-grid {
      display: flex;
      gap: 20px;
    }

    .ar-action-card {
      flex: 1;
      height: 220px;
      background: linear-gradient(180deg, #0e3b63 0%, #0a2b47 100%);
      border: 1px solid #1480b8;
      border-radius: 10px;
      padding: 24px 20px;
      display: flex;
      flex-direction: column;
      align-items: center;
      text-align: center;
      cursor: pointer;
      transition: transform 0.15s, border-color 0.15s, box-shadow 0.15s;
    }

    .ar-action-card:hover {
      transform: translateY(-2px);
      border-color: var(--ar-cyan);
      box-shadow: 0 8px 24px rgba(0, 162, 232, 0.2);
    }

    .ar-action-card.gold-border {
      background: linear-gradient(180deg, #10344f 0%, #0a263a 100%);
      border: 1px solid rgba(234, 179, 8, 0.45);
      box-shadow: 0 0 16px rgba(234, 179, 8, 0.06);
    }

    .ar-action-card.gold-border:hover {
      border-color: #f1c40f;
      box-shadow: 0 8px 24px rgba(234, 179, 8, 0.2);
    }

    .card-icon-wrap {
      height: 70px;
      display: flex;
      align-items: center;
      justify-content: center;
      margin-bottom: 12px;
    }

    .card-title {
      font-size: 17px;
      font-weight: 700;
      color: #fff;
      margin-bottom: 8px;
    }

    .card-desc {
      font-size: 13px;
      color: #8bbdde;
      line-height: 1.45;
    }

    .soc-header-label {
      font-size: 13px;
      font-weight: 600;
      color: #fff;
      margin-bottom: 10px;
    }

    .soc-cards-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 20px;
    }

    .soc-card {
      background: #0b2d4c;
      border: 1px solid #146294;
      border-radius: 8px;
      padding: 16px 20px;
      cursor: pointer;
      transition: background 0.15s, border-color 0.15s;
    }

    .soc-card:hover {
      background: #0e375d;
      border-color: var(--ar-cyan);
    }

    .soc-card-title {
      font-size: 14px;
      font-weight: 700;
      color: #fff;
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 6px;
    }

    .soc-card-desc {
      font-size: 12px;
      color: #8bbdde;
      line-height: 1.45;
    }

    .welcome-footer-bar {
      margin-top: 15px;
      display: flex;
      align-items: center;
      justify-content: flex-end;
      gap: 8px;
      font-size: 12px;
      color: var(--ar-text-muted);
    }

    .guest-pill {
      background: var(--ar-cyan);
      color: #fff;
      font-weight: 700;
      padding: 2px 8px;
      border-radius: 3px;
      font-size: 11px;
    }

    /* ========================================================
       PAGE 2: PUBLIC SUBMISSIONS FEED (14 Dense Production Rows)
       ======================================================== */
    .submissions-page {
      padding: 16px 24px;
      overflow-y: auto;
      background: var(--ar-bg-surface);
      display: flex;
      flex-direction: column;
      gap: 12px;
      position: relative;
    }

    .sub-top-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      position: relative;
    }

    .sub-top-header h1 {
      font-size: 26px;
      font-weight: 600;
      color: #e5edf5;
      letter-spacing: -0.2px;
    }

    .sub-search-box {
      width: 320px;
      height: 36px;
      background: rgba(255, 255, 255, 0.08);
      border: 1px solid rgba(255, 255, 255, 0.12);
      border-radius: 4px;
      display: flex;
      align-items: center;
      padding: 0 10px;
      gap: 8px;
      position: relative;
    }

    .sub-search-box input {
      flex: 1;
      background: transparent;
      border: none;
      color: #fff;
      font-size: 12px;
      outline: none;
    }

    .sub-search-box input::placeholder {
      color: #7899b8;
    }

    .filter-funnel-btn {
      cursor: pointer;
      display: flex;
      align-items: center;
      justify-content: center;
      color: #7899b8;
      transition: color 0.15s;
    }

    .filter-funnel-btn:hover, .filter-funnel-btn.active {
      color: var(--ar-cyan);
    }

    /* Submissions Filter Flyout */
    .sub-filter-flyout {
      position: absolute;
      top: 44px;
      right: 0;
      width: 280px;
      background: #0b1e33;
      border: 1px solid #14466b;
      border-radius: 6px;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.7);
      padding: 14px;
      display: none;
      flex-direction: column;
      gap: 12px;
      z-index: 100;
    }

    .sub-filter-flyout.active {
      display: flex;
    }

    .filter-group-title {
      font-size: 11px;
      font-weight: 700;
      color: #557899;
      text-transform: uppercase;
      margin-bottom: 4px;
    }

    .filter-option-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 12px;
      color: #c4d7e6;
      cursor: pointer;
      padding: 2px 0;
    }

    .sub-feed-container {
      display: flex;
      flex-direction: column;
      gap: 6px;
      flex: 1;
    }

    .sub-feed-row {
      background: var(--ar-bg-row);
      border: 1px solid rgba(255, 255, 255, 0.05);
      border-radius: 4px;
      padding: 8px 14px;
      display: grid;
      grid-template-columns: 200px 55px 150px 1fr 270px;
      align-items: center;
      gap: 14px;
      cursor: pointer;
      transition: background 0.12s, border-color 0.12s;
    }

    .sub-feed-row:hover {
      background: var(--ar-bg-row-hover);
      border-color: rgba(0, 162, 232, 0.4);
    }

    .sub-os-cell {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .sub-os-logo svg {
      width: 20px;
      height: 20px;
      flex-shrink: 0;
    }

    .sub-os-meta {
      display: flex;
      flex-direction: column;
      gap: 1px;
    }

    .sub-os-name {
      font-size: 12px;
      font-weight: 600;
      color: #fff;
      white-space: nowrap;
    }

    .sub-os-date {
      font-size: 10.5px;
      color: #7193b2;
      white-space: nowrap;
    }

    .sub-status-icons {
      display: flex;
      align-items: center;
      gap: 6px;
      color: #7193b2;
      font-size: 13px;
    }

    .sub-verdict-pill {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 3px;
      font-size: 11px;
      font-weight: 700;
      color: #fff;
      text-align: center;
      white-space: nowrap;
    }

    .sub-verdict-pill.malicious { background: var(--ar-red); }
    .sub-verdict-pill.suspicious { background: var(--ar-orange); }
    .sub-verdict-pill.clean { background: var(--ar-teal); }

    .sub-sample-cell {
      display: flex;
      flex-direction: column;
      gap: 1px;
      overflow: hidden;
    }

    .sub-sample-name {
      font-size: 12.5px;
      font-weight: 600;
      color: #fff;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .sub-sample-type {
      font-size: 10.5px;
      color: #7193b2;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .sub-tag-row {
      display: flex;
      gap: 4px;
      margin-top: 2px;
      flex-wrap: wrap;
    }

    .sub-tag {
      background: rgba(255, 255, 255, 0.08);
      color: #a4c4e0;
      font-size: 9.5px;
      font-family: var(--font-mono);
      padding: 1px 5px;
      border-radius: 2px;
    }

    .sub-hashes-cell {
      font-family: var(--font-mono);
      font-size: 9.5px;
      display: flex;
      flex-direction: column;
      gap: 1px;
      color: #7193b2;
    }

    .hash-line {
      display: flex;
      align-items: center;
      gap: 4px;
      white-space: nowrap;
    }

    .hash-key {
      color: #557898;
      width: 44px;
    }

    .hash-copy {
      opacity: 0.6;
      cursor: pointer;
    }

    .hash-copy:hover {
      opacity: 1;
      color: var(--ar-cyan);
    }

    .hash-val {
      color: #a8c7e2;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .sub-pagination-strip {
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 8px 0;
    }

    .sub-pag-pill {
      background: #182e47;
      border: 1px solid rgba(255, 255, 255, 0.08);
      border-radius: 4px;
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 3px 10px;
      font-size: 11px;
      font-weight: 700;
      color: #fff;
    }

    .sub-pag-btn {
      background: none;
      border: none;
      color: #7193b2;
      cursor: pointer;
      padding: 2px 6px;
      font-weight: bold;
    }

    .sub-pag-btn:hover { color: #fff; }

    /* ========================================================
       PAGE 3: LIVE SPLIT COCKPIT (1:1 with sample_ui_ironchain.png)
       ======================================================== */
    .cockpit-page {
      display: flex;
      flex-direction: column;
      height: 100vh;
      overflow: hidden;
      background: #081524;
    }

    .cockpit-split-body {
      flex: 1;
      display: grid;
      grid-template-columns: 55% 45%;
      height: calc(100vh - 32px);
      overflow: hidden;
    }

    .cockpit-left-deck {
      display: flex;
      flex-direction: column;
      border-right: 1px solid var(--ar-border);
      height: 100%;
      overflow: hidden;
      background: #000;
    }

    /* VM Desktop Screen */
    .vm-live-screen {
      flex: 62;
      position: relative;
      background: #02070e;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }

    .vm-ransom-wallpaper {
      flex: 1;
      position: relative;
      display: flex;
      align-items: center;
      justify-content: center;
      background: radial-gradient(circle at center, #1b0505 0%, #060202 70%);
      overflow: hidden;
    }

    .ransom-big-text {
      position: absolute;
      top: 12%;
      text-align: center;
      color: #a81c1c;
      font-size: 26px;
      font-weight: 900;
      letter-spacing: 2px;
      text-transform: uppercase;
      text-shadow: 0 0 12px rgba(255, 0, 0, 0.4);
      user-select: none;
    }

    .vm-desktop-icons {
      position: absolute;
      top: 14px;
      left: 14px;
      display: flex;
      flex-direction: column;
      gap: 16px;
      z-index: 5;
    }

    .desktop-icon-item {
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 3px;
      width: 60px;
      text-align: center;
      color: #fff;
      font-size: 10px;
      cursor: pointer;
      text-shadow: 1px 1px 2px #000;
    }

    /* Windows 10 Notepad Window */
    .vm-notepad-window {
      width: 390px;
      background: #ffffff;
      color: #000000;
      border: 1px solid #707070;
      border-radius: 2px;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.8);
      position: absolute;
      top: 20%;
      left: 20%;
      z-index: 10;
      font-family: var(--font-sans);
    }

    .notepad-titlebar {
      background: #ffffff;
      padding: 3px 8px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 11px;
      border-bottom: 1px solid #e0e0e0;
      color: #333;
    }

    .notepad-title-controls {
      display: flex;
      gap: 10px;
      font-size: 11px;
      color: #666;
    }

    .notepad-menubar {
      display: flex;
      gap: 10px;
      padding: 2px 8px;
      font-size: 11px;
      color: #333;
      border-bottom: 1px solid #eee;
    }

    .notepad-body {
      padding: 10px 12px;
      font-family: var(--font-mono);
      font-size: 10.5px;
      line-height: 1.45;
      color: #111;
      height: 190px;
      overflow-y: auto;
    }

    /* Taskbar Context Menu */
    .vm-context-menu {
      position: absolute;
      bottom: 34px;
      left: 44%;
      width: 190px;
      background: #2b2b2b;
      border: 1px solid #444;
      box-shadow: 0 4px 16px rgba(0,0,0,0.6);
      border-radius: 2px;
      padding: 4px 0;
      z-index: 15;
      color: #ddd;
      font-size: 11px;
    }

    .ctx-item {
      padding: 4px 14px;
      display: flex;
      justify-content: space-between;
      cursor: pointer;
    }

    .ctx-item:hover {
      background: #404040;
      color: #fff;
    }

    .ctx-sep {
      height: 1px;
      background: #444;
      margin: 3px 0;
    }

    .vm-floating-mouse-prompt {
      position: absolute;
      bottom: 10px;
      background: #0b1c2b;
      border: 1px solid #14466b;
      border-radius: 18px;
      padding: 4px 16px;
      display: flex;
      align-items: center;
      gap: 10px;
      font-size: 11px;
      font-weight: 700;
      color: #fff;
      box-shadow: 0 4px 12px rgba(0,0,0,0.6);
      z-index: 20;
    }

    .win-taskbar-strip {
      height: 32px;
      background: #101010;
      border-top: 1px solid #282828;
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 8px;
      font-size: 11px;
      color: #bbb;
      z-index: 25;
    }

    /* Horizontal Network Telemetry Table */
    .cockpit-network-panel {
      flex: 38;
      display: flex;
      background: #0c1b2c;
      border-top: 2px solid #143554;
      position: relative;
      overflow: hidden;
    }

    .net-vertical-rail {
      width: 24px;
      background: #091522;
      border-right: 1px solid #143554;
      display: flex;
      flex-direction: column;
      align-items: center;
      padding-top: 8px;
      gap: 20px;
    }

    .net-vert-tab {
      writing-mode: vertical-rl;
      transform: rotate(180deg);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 1px;
      color: #557899;
      cursor: pointer;
      padding: 4px 0;
    }

    .net-vert-tab.active {
      color: var(--ar-cyan);
    }

    .net-panel-main {
      flex: 1;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }

    .net-tabs-bar {
      display: flex;
      align-items: center;
      background: #0a1b2d;
      border-bottom: 1px solid #143554;
      padding: 0 8px;
      height: 32px;
      gap: 12px;
    }

    .net-tab-btn {
      display: flex;
      align-items: center;
      gap: 6px;
      padding: 0 8px;
      height: 100%;
      font-size: 11.5px;
      font-weight: 600;
      color: #799ab8;
      cursor: pointer;
      border-bottom: 2px solid transparent;
    }

    .net-tab-btn.active {
      color: #fff;
      border-bottom-color: var(--ar-cyan);
    }

    .net-count-pill {
      background: rgba(255, 255, 255, 0.08);
      font-size: 10px;
      padding: 1px 6px;
      border-radius: 10px;
      font-family: var(--font-mono);
    }

    .net-table-container {
      flex: 1;
      overflow-y: auto;
    }

    .net-dense-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 11px;
      font-family: var(--font-mono);
    }

    .net-dense-table th {
      background: #0a1b2d;
      color: #5a7d9f;
      text-align: left;
      padding: 5px 8px;
      font-weight: 600;
      position: sticky;
      top: 0;
      border-bottom: 1px solid #143554;
      font-size: 10.5px;
      z-index: 5;
    }

    .net-dense-table td {
      padding: 4px 8px;
      border-bottom: 1px solid rgba(255, 255, 255, 0.03);
      color: #c0d8ef;
      white-space: nowrap;
    }

    .net-dense-table tr:hover {
      background: #142a42;
      cursor: pointer;
    }

    /* Right Deck: Analysis Header + Process Tree */
    .cockpit-right-deck {
      display: flex;
      flex-direction: column;
      height: 100%;
      overflow: hidden;
      background: #0a1827;
      position: relative;
    }

    .threat-banner-top {
      height: 28px;
      background: #e74c3c;
      color: #fff;
      font-weight: 800;
      font-size: 12px;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      letter-spacing: 0.5px;
    }

    .cockpit-analysis-header {
      padding: 12px 16px;
      background: #0d2238;
      border-bottom: 1px solid var(--ar-border);
      display: flex;
      gap: 14px;
    }

    .header-os-badge {
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 4px;
      width: 70px;
      flex-shrink: 0;
    }

    .header-os-badge svg {
      width: 36px;
      height: 36px;
    }

    .header-os-label {
      font-size: 10.5px;
      color: #7193b2;
      font-weight: 600;
    }

    .header-details-col {
      flex: 1;
      display: flex;
      flex-direction: column;
      gap: 6px;
      overflow: hidden;
    }

    .header-title-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    .header-title-row h2 {
      font-size: 17px;
      font-weight: 700;
      color: #fff;
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .header-meta-strip {
      font-size: 11px;
      font-family: var(--font-mono);
      color: #799ab8;
      display: flex;
      gap: 10px;
      flex-wrap: wrap;
    }

    .header-pills-row {
      display: flex;
      gap: 4px;
      flex-wrap: wrap;
    }

    .header-pill {
      background: #143554;
      color: #8bbdde;
      font-size: 10px;
      font-family: var(--font-mono);
      padding: 2px 6px;
      border-radius: 2px;
    }

    .header-actions-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-top: 4px;
    }

    .header-indicators {
      display: flex;
      gap: 6px;
      color: #799ab8;
      font-size: 12px;
    }

    .header-btn-group {
      display: flex;
      gap: 6px;
    }

    .hbtn {
      background: #143554;
      border: 1px solid #1c4a75;
      color: #fff;
      font-size: 11px;
      font-weight: 600;
      padding: 3px 10px;
      border-radius: 3px;
      cursor: pointer;
      display: flex;
      align-items: center;
      gap: 4px;
    }

    .hbtn:hover { background: #1b4975; }

    /* CPU/RAM Histogram Strip */
    .histogram-bar-strip {
      height: 28px;
      background: #091724;
      border-bottom: 1px solid var(--ar-border);
      display: flex;
      align-items: center;
      padding: 0 16px;
      justify-content: space-between;
      font-size: 11px;
      font-family: var(--font-mono);
    }

    .hist-cpu-wrap {
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .hist-bars {
      display: flex;
      align-items: flex-end;
      gap: 2px;
      height: 14px;
    }

    .hbar {
      width: 3px;
      background: var(--ar-cyan);
      border-radius: 1px;
    }
    .hbar.yellow { background: #f1c40f; }
    .hbar.red { background: #e74c3c; }

    /* Process Tab Bar */
    .proc-tab-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      background: #0a1b2d;
      border-bottom: 1px solid var(--ar-border);
      padding: 0 16px;
      height: 32px;
    }

    .proc-tabs-left {
      display: flex;
      gap: 16px;
      height: 100%;
    }

    .ptab {
      display: flex;
      align-items: center;
      gap: 6px;
      font-size: 12px;
      font-weight: 600;
      color: #799ab8;
      cursor: pointer;
      border-bottom: 2px solid transparent;
    }

    .ptab.active {
      color: #fff;
      border-bottom-color: var(--ar-cyan);
    }

    .proc-filter-right {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 11px;
    }

    .proc-filter-right input {
      background: rgba(255, 255, 255, 0.08);
      border: 1px solid rgba(255, 255, 255, 0.12);
      border-radius: 3px;
      padding: 2px 8px;
      font-size: 11px;
      color: #fff;
      outline: none;
      width: 140px;
    }

    .red-warning-strip {
      background: #961b1b;
      color: #fff;
      font-size: 11px;
      font-weight: 600;
      text-align: center;
      padding: 3px 0;
    }

    /* 16-Node Process Tree */
    .proc-tree-viewport {
      flex: 1;
      overflow-y: auto;
      padding: 8px 12px;
      display: flex;
      flex-direction: column;
      gap: 3px;
    }

    .tree-row {
      display: flex;
      align-items: center;
      padding: 4px 8px;
      border-radius: 3px;
      font-family: var(--font-mono);
      font-size: 11px;
      cursor: pointer;
      border-left: 3px solid #00a2e8;
      background: #0f243a;
      transition: background 0.12s, border-color 0.12s;
    }

    .tree-row:hover { background: #17385a; }
    .tree-row.selected {
      background: #1c456e !important;
      border-left-color: #00b0f0 !important;
      box-shadow: 0 0 8px rgba(0, 162, 232, 0.3);
    }

    .tree-row.malicious { border-left-color: #e74c3c; }
    .tree-row.suspicious { border-left-color: #e67e22; }

    .tree-indent-0 { margin-left: 0; }
    .tree-indent-1 { margin-left: 18px; }
    .tree-indent-2 { margin-left: 36px; }
    .tree-indent-3 { margin-left: 54px; }
    .tree-indent-4 { margin-left: 72px; }

    .tree-branch-symbol {
      color: #3b74a6;
      margin-right: 5px;
    }

    .tree-pid-badge {
      background: #143554;
      color: #8bbdde;
      font-size: 10px;
      padding: 1px 5px;
      border-radius: 2px;
      margin-right: 6px;
    }

    .tree-proc-name {
      color: #fff;
      font-weight: 700;
      margin-right: 6px;
    }

    .tree-badge-pe {
      background: #194b75;
      color: #fff;
      font-size: 9px;
      padding: 1px 4px;
      border-radius: 2px;
      margin-right: 6px;
    }

    .tree-cmd-preview {
      color: #799ab8;
      font-size: 10px;
      flex: 1;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .tree-counters {
      display: flex;
      gap: 6px;
      font-size: 10px;
      color: #a4c4e0;
      margin-left: 6px;
    }

    /* Global Bottom Footer Bar */
    .cockpit-bottom-bar {
      height: 32px;
      background: #07121d;
      border-top: 1px solid var(--ar-border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 16px;
      font-size: 11px;
      color: var(--ar-text-dim);
    }

    .cbar-left {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .cbar-info-btn {
      background: var(--ar-cyan);
      color: #fff;
      font-weight: 700;
      padding: 1px 6px;
      border-radius: 2px;
      font-size: 10px;
    }

    .cbar-right {
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .cbar-ally-pill {
      background: #123e61;
      color: #fff;
      font-weight: 700;
      padding: 2px 6px;
      border-radius: 2px;
    }

    /* ========================================================
       DRAWERS: PROCESS DETAILS & NETWORK STREAM
       ======================================================== */
    .proc-details-drawer {
      position: absolute;
      bottom: 0;
      left: 0;
      right: 0;
      background: #091a2b;
      border-top: 2px solid var(--ar-cyan);
      box-shadow: 0 -8px 24px rgba(0, 0, 0, 0.6);
      padding: 16px 20px;
      display: none;
      z-index: 40;
    }

    .proc-details-drawer.active {
      display: block;
    }

    .pdrawer-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 12px;
    }

    .pdrawer-header-left {
      display: flex;
      align-items: center;
      gap: 10px;
      font-size: 14px;
      font-weight: 700;
      color: #fff;
    }

    .pdrawer-body-grid {
      display: grid;
      grid-template-columns: 1fr 140px;
      gap: 20px;
      align-items: center;
    }

    .pdrawer-circular-gauge {
      width: 110px;
      height: 110px;
      border-radius: 50%;
      border: 8px solid #ff5252;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      background: #0c2035;
      margin-left: auto;
      transition: border-color 0.2s;
    }

    .pdrawer-gauge-num {
      font-size: 36px;
      font-weight: 900;
      color: #fff;
      line-height: 1;
    }

    .pdrawer-gauge-num span {
      display: block;
      font-size: 10px;
      font-weight: 700;
      color: var(--ar-cyan);
      letter-spacing: 1px;
      margin-top: 3px;
    }

    .pdrawer-cmd-box {
      margin-top: 10px;
      background: #06111d;
      border: 1px solid #143554;
      padding: 6px 10px;
      border-radius: 3px;
      font-family: var(--font-mono);
      font-size: 11px;
      color: #79a6cb;
    }

    .net-stream-drawer {
      position: absolute;
      top: 32px;
      right: 0;
      bottom: 0;
      width: 480px;
      background: #0a1b2d;
      border-left: 1px solid var(--ar-border);
      box-shadow: -8px 0 24px rgba(0,0,0,0.6);
      display: none;
      flex-direction: column;
      padding: 14px;
      z-index: 35;
      overflow-y: auto;
    }

    .net-stream-drawer.active {
      display: flex;
    }

    .drawer-close-btn {
      cursor: pointer;
      font-size: 16px;
      color: #799ab8;
    }

    .drawer-close-btn:hover { color: #fff; }

    /* ========================================================
       PAGE 4: REPORT SCREEN (1:1 with tier1_report.png)
       ======================================================== */
    .report-screen {
      padding: 30px;
      overflow-y: auto;
      background: #112235;
      display: flex;
      flex-direction: column;
      align-items: center;
    }

    .report-paper-card {
      width: 1000px;
      background: #ffffff;
      color: #1a202c;
      border-radius: 8px;
      box-shadow: 0 10px 40px rgba(0, 0, 0, 0.4);
      padding: 36px 44px;
      display: flex;
      flex-direction: column;
      gap: 24px;
    }

    .report-top-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      border-bottom: 2px solid #e2e8f0;
      padding-bottom: 16px;
    }

    .report-nav-tabs {
      display: flex;
      gap: 20px;
      font-size: 13px;
      font-weight: 600;
      color: #4a5568;
    }

    .report-nav-tabs span.active {
      color: #00a2e8;
      border-bottom: 2px solid #00a2e8;
      padding-bottom: 4px;
    }

    .report-os-summary-box {
      background: #f7fafc;
      border: 1px solid #e2e8f0;
      border-radius: 6px;
      padding: 16px 20px;
      display: flex;
      gap: 40px;
      font-size: 13px;
    }

    .report-section-title {
      font-size: 18px;
      font-weight: 800;
      color: #1a202c;
      border-bottom: 1px solid #cbd5e0;
      padding-bottom: 8px;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    /* ========================================================
       MODAL: NEW TASK DETONATION (1:1 with sandbox-environments.png)
       ======================================================== */
    .ar-modal-overlay {
      position: fixed;
      top: 0;
      left: 0;
      right: 0;
      bottom: 0;
      background: rgba(4, 12, 20, 0.85);
      backdrop-filter: blur(4px);
      display: none;
      align-items: center;
      justify-content: center;
      z-index: 1000;
    }

    .ar-modal-overlay.active {
      display: flex;
    }

    .ar-modal-card {
      width: 980px;
      background: #0c2035;
      border: 1px solid #14466b;
      border-radius: 8px;
      box-shadow: 0 16px 48px rgba(0, 0, 0, 0.8);
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }

    .modal-top-tabs {
      background: #081726;
      border-bottom: 1px solid #14466b;
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 20px;
      height: 48px;
    }

    .m-tabs-left {
      display: flex;
      gap: 24px;
      height: 100%;
    }

    .m-tab-item {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: 13px;
      font-weight: 700;
      color: #fff;
      cursor: pointer;
      border-bottom: 2px solid transparent;
      height: 100%;
    }

    .m-tab-item.active {
      border-bottom-color: var(--ar-cyan);
    }

    .m-tabs-right {
      display: flex;
      align-items: center;
      gap: 16px;
      font-size: 12px;
      color: var(--ar-text-secondary);
    }

    .modal-subheader {
      padding: 10px 20px;
      background: #0a1b2d;
      border-bottom: 1px solid #14466b;
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 12px;
    }

    .mode-pill-toggle {
      display: flex;
      background: #081726;
      border: 1px solid #14466b;
      border-radius: 4px;
      overflow: hidden;
    }

    .mode-btn {
      padding: 4px 12px;
      cursor: pointer;
      color: var(--ar-text-dim);
      font-weight: 600;
    }

    .mode-btn.active {
      background: #14466b;
      color: #fff;
    }

    .modal-2col-body {
      display: grid;
      grid-template-columns: 1fr 1fr;
      padding: 20px;
      gap: 20px;
      background: #0c2035;
    }

    .m-col-card {
      display: flex;
      flex-direction: column;
      gap: 14px;
    }

    .m-field-title {
      font-size: 12.5px;
      font-weight: 700;
      color: #fff;
    }

    .m-upload-dropzone {
      border: 1px dashed var(--ar-cyan);
      border-radius: 4px;
      padding: 12px 14px;
      background: #081a2c;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }

    .m-select-input {
      width: 100%;
      height: 32px;
      background: #081a2c;
      border: 1px solid #14466b;
      border-radius: 4px;
      color: #fff;
      font-size: 12px;
      padding: 0 10px;
      outline: none;
    }

    .os-category-title {
      font-size: 11px;
      font-weight: 700;
      color: #557899;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      margin-bottom: 4px;
      margin-top: 4px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      cursor: pointer;
    }

    .os-category-content {
      display: flex;
      flex-direction: column;
      gap: 4px;
    }

    .os-accordion-box {
      border: 1px solid #14466b;
      border-radius: 4px;
      overflow: hidden;
    }

    .os-accordion-header {
      background: #10344f;
      padding: 8px 12px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      color: #fff;
      font-size: 12.5px;
      font-weight: 700;
      cursor: pointer;
    }

    .os-tile-list {
      display: flex;
      flex-direction: column;
    }

    .os-tile {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 8px 12px;
      background: #0a1e30;
      border-bottom: 1px solid #143554;
      cursor: pointer;
      color: #c4d7e6;
      font-size: 12px;
      transition: background 0.12s;
    }

    .os-tile:hover {
      background: #143554;
      color: #fff;
    }

    .os-tile.selected {
      background: #123e61;
      color: #fff;
      font-weight: 600;
    }

    .os-tile:last-child {
      border-bottom: none;
    }

    .os-tile-icon {
      width: 20px;
      height: 20px;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .m-bottom-split-btn {
      height: 44px;
      background: var(--ar-green);
      border: none;
      border-radius: 4px;
      color: #052618;
      font-size: 14px;
      font-weight: 800;
      display: flex;
      align-items: center;
      cursor: pointer;
      overflow: hidden;
      box-shadow: 0 4px 16px rgba(0, 214, 143, 0.35);
      transition: background 0.15s;
    }

    .m-bottom-split-btn:hover { background: #00e89b; }

    .m-btn-main {
      flex: 1;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      height: 100%;
    }

    .m-btn-auto {
      padding: 0 16px;
      border-left: 1px solid rgba(0, 0, 0, 0.15);
      display: flex;
      align-items: center;
      gap: 4px;
      height: 100%;
    }
  </style>
</head>
<body>

  <!-- ========================================================
       0. FAR-LEFT 32px WORKSPACE SWITCHER DOCK
       ======================================================== -->
  <div class="ar-dock">
    <div class="dock-avatar active" title="Active Workspace: Threat Hunting">AR</div>
    <div class="dock-avatar secondary" title="Teamspace: SOC Level 1">SOC</div>
    <div class="dock-plus-btn" title="Create or Join Workspace">+</div>
    <div style="flex: 1;"></div>
    <div style="color: #43698c; font-size: 13px; cursor: pointer;" title="System Status: Healthy">●</div>
  </div>

  <!-- ========================================================
       1. MAIN LEFT NAVIGATION RAIL
       ======================================================== -->
  <aside class="ar-rail" id="main-rail">
    <div class="rail-header" onclick="showPage('welcome')">
      <!-- ANY.RUN Brand Logo (Cyan Overlapping Play Triangle) -->
      <svg class="ar-logo-mark" viewBox="0 0 100 100">
        <polygon points="15,10 85,50 15,90" fill="none" stroke="#00a2e8" stroke-width="8"/>
        <polygon points="25,25 70,50 25,75" fill="#00a2e8" opacity="0.35"/>
        <polygon points="40,35 70,50 40,65" fill="#00a2e8"/>
      </svg>
      <div class="ar-logo-text">
        <span>ANY</span>
        <span style="color: #00a2e8;">.</span>
        <span>RUN</span>
      </div>
    </div>

    <div class="rail-btn-wrap">
      <button class="ar-new-task-btn" onclick="openDetonationModal()">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
          <line x1="12" y1="5" x2="12" y2="19"></line>
          <line x1="5" y1="12" x2="19" y2="12"></line>
        </svg>
        <span>New analysis</span>
      </button>
    </div>

    <div class="rail-menu-list">
      <a class="ar-nav-item" id="nav-reports" onclick="showPage('welcome')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path><polyline points="14 2 14 8 20 8"></polyline></svg>
        <span>Reports</span>
      </a>
      <a class="ar-nav-item active" id="nav-submissions" onclick="showPage('submissions')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg>
        <span>Submissions</span>
      </a>
      <a class="ar-nav-item" id="nav-cockpit" onclick="showPage('cockpit')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"></rect><line x1="8" y1="21" x2="16" y2="21"></line><line x1="12" y1="17" x2="12" y2="21"></line></svg>
        <span>Interactive Task</span>
      </a>
      <a class="ar-nav-item" id="nav-teamspace" onclick="showPage('welcome')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"></path><circle cx="9" cy="7" r="4"></circle><path d="M23 21v-2a4 4 0 0 0-3-3.87"></path><path d="M16 3.13a4 4 0 0 1 0 7.75"></path></svg>
        <span>Teamspace</span>
      </a>
      <a class="ar-nav-item" id="nav-ti" onclick="showPage('welcome')">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="12" r="3"></circle><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"></path></svg>
        <span>TI</span>
      </a>
    </div>

    <div class="rail-footer-list">
      <a class="ar-nav-item" href="#pricing">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="9" cy="21" r="1"></circle><circle cx="20" cy="21" r="1"></circle><path d="M1 1h4l2.68 13.39a2 2 0 0 0 2 1.61h9.72a2 2 0 0 0 2-1.61L23 6H6"></path></svg>
        <span>Pricing</span>
      </a>
      <a class="ar-nav-item" href="#contacts">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"></path><polyline points="22,6 12,13 2,6"></polyline></svg>
        <span>Contacts</span>
      </a>
      <a class="ar-nav-item" href="#faq">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="12" r="10"></circle><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"></path><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>
        <span>FAQ</span>
      </a>
      <a class="ar-nav-item" href="#signin">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"></path><polyline points="10 17 15 12 10 7"></polyline><line x1="15" y1="12" x2="3" y2="12"></line></svg>
        <span>Sign in</span>
      </a>
    </div>
  </aside>

  <!-- ========================================================
       MAIN WORKSPACE
       ======================================================== -->
  <main class="ar-workspace">

    <!-- PAGE 1: WELCOME SCREEN -->
    <section class="ar-page active welcome-screen" id="page-welcome">
      <div class="welcome-center-box">
        <div class="welcome-header">
          <h1>Start your analysis</h1>
          <p>Interact with cyber threats inside Windows, Linux, macOS, and Android VMs to trigger full attack execution.</p>
        </div>

        <div>
          <div class="section-label-row">
            <div class="section-label-left">Deep interactive investigation in full environment</div>
            <div class="section-label-right">
              Safebrowsing <span class="beta-badge-gold">beta</span>
            </div>
          </div>

          <div class="action-cards-grid">
            <div class="ar-action-card" onclick="openDetonationModal()">
              <div class="card-icon-wrap">
                <svg width="46" height="46" viewBox="0 0 24 24" fill="none" stroke="#00b0f0" stroke-width="1.6">
                  <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
                  <polyline points="14 2 14 8 20 8"></polyline>
                  <polyline points="12 18 12 12"></polyline>
                  <polyline points="9 15 12 12 15 15"></polyline>
                </svg>
              </div>
              <div class="card-title">Submit File / Email</div>
              <div class="card-desc">Detonate an object to observe its malicious activity</div>
            </div>

            <div class="ar-action-card" onclick="openDetonationModal()">
              <div class="card-icon-wrap">
                <svg width="46" height="46" viewBox="0 0 24 24" fill="none" stroke="#00b0f0" stroke-width="1.8">
                  <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path>
                  <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path>
                </svg>
              </div>
              <div class="card-title">Submit URL</div>
              <div class="card-desc">Investigate malicious and phishing activity and inspect downloaded files</div>
            </div>

            <div class="ar-action-card gold-border" onclick="openDetonationModal()">
              <div class="card-icon-wrap">
                <svg width="50" height="50" viewBox="0 0 48 48" fill="none" stroke="#3bc8f4" stroke-width="1.8">
                  <circle cx="21" cy="21" r="14" stroke="#3bc8f4" stroke-width="1.8"/>
                  <ellipse cx="21" cy="21" rx="7" ry="14" stroke="#3bc8f4" stroke-width="1.8"/>
                  <line x1="7" y1="21" x2="35" y2="21" stroke="#3bc8f4" stroke-width="1.8"/>
                  <circle cx="33" cy="33" r="8" stroke="#3bc8f4" stroke-width="2.2" fill="#0d243a"/>
                  <line x1="39" y1="39" x2="45" y2="45" stroke="#3bc8f4" stroke-width="2.5" stroke-linecap="round"/>
                </svg>
              </div>
              <div class="card-title">Check Suspicious Links</div>
              <div class="card-desc">Open any URL to verify its content fast and easily</div>
            </div>
          </div>
        </div>

        <div>
          <div class="soc-header-label">Power your SOC with ANY.RUN solutions</div>
          <div class="soc-cards-grid">
            <div class="soc-card">
              <div class="soc-card-title">
                <span style="display: flex; align-items: center; gap: 8px;">
                  <span style="color: var(--ar-cyan); font-weight: 800;">[=]</span> TI Feeds
                </span>
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                  <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path>
                  <polyline points="15 3 21 3 21 9"></polyline>
                  <line x1="10" y1="14" x2="21" y2="3"></line>
                </svg>
              </div>
              <div class="soc-card-desc">Prevent attacks with actionable IOC streams and automate detection in SIEM, SOAR, and TIP</div>
            </div>

            <div class="soc-card">
              <div class="soc-card-title">
                <span style="display: flex; align-items: center; gap: 8px;">
                  <span style="color: var(--ar-cyan);">⚙</span> TI Lookup
                </span>
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                  <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path>
                  <polyline points="15 3 21 3 21 9"></polyline>
                  <line x1="10" y1="14" x2="21" y2="3"></line>
                </svg>
              </div>
              <div class="soc-card-desc">Enrich investigations and respond faster with IOCs, IOBs, and IOAs from live attack data</div>
            </div>
          </div>
        </div>

        <div class="welcome-footer-bar">
          <span>Your current status <span class="guest-pill">Guest</span></span>
          <span>Access Period: <strong style="color: #fff;">unlimited</strong></span>
          <span>👍</span>
        </div>
      </div>
    </section>

    <!-- PAGE 2: PUBLIC SUBMISSIONS FEED (14 Dense Production Rows) -->
    <section class="ar-page submissions-page" id="page-submissions">
      <div class="sub-top-header">
        <h1>Public submissions</h1>
        <div class="sub-search-box">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#7899b8" stroke-width="2">
            <circle cx="11" cy="11" r="8"></circle>
            <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          </svg>
          <input type="text" id="sub-filter-input" placeholder="Type hash or tag to search" oninput="filterSubmissions()">
          <div class="filter-funnel-btn" id="sub-funnel-toggle" onclick="toggleFilterFlyout()" title="Filter by OS / Verdict / Type">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"></polygon>
            </svg>
          </div>

          <!-- Filter Popover Flyout -->
          <div class="sub-filter-flyout" id="sub-filter-flyout">
            <div>
              <div class="filter-group-title">Threat Verdict</div>
              <div class="filter-option-row"><label><input type="checkbox" checked onchange="filterSubmissions()"> Malicious activity</label> <span style="color: #799ab8;">(8)</span></div>
              <div class="filter-option-row"><label><input type="checkbox" checked onchange="filterSubmissions()"> Suspicious activity</label> <span style="color: #799ab8;">(3)</span></div>
              <div class="filter-option-row"><label><input type="checkbox" checked onchange="filterSubmissions()"> No threats detected</label> <span style="color: #799ab8;">(3)</span></div>
            </div>
            <div>
              <div class="filter-group-title">Environment</div>
              <div class="filter-option-row"><label><input type="checkbox" checked onchange="filterSubmissions()"> Windows 7</label> <span style="color: #799ab8;">(10)</span></div>
              <div class="filter-option-row"><label><input type="checkbox" checked onchange="filterSubmissions()"> Windows 10</label> <span style="color: #799ab8;">(3)</span></div>
              <div class="filter-option-row"><label><input type="checkbox" checked onchange="filterSubmissions()"> Windows 11</label> <span style="color: #799ab8;">(1)</span></div>
            </div>
          </div>
        </div>
      </div>

      <div class="sub-feed-container" id="sub-feed-rows">
        <!-- 1. Word Doc -->
        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Professional 32bit</span><span class="sub-os-date">16 October 2026, 10:51</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>📄</span></div>
          <div><span class="sub-verdict-pill suspicious">Suspicious activity</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">5148886337-UjirosNvMaynYulpffNMeMneHCpeF.docx</span><span class="sub-sample-type">Microsoft Word 2007+</span></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">6E6CFB97560E16DDF66C0F35420EEFDA</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">9F133D25D3188806BD6AD410D3505FFB9069F894</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">9354BA7C883E0FB1CE1E16408CEE659262727D65E1C84BA4983C51BB0C5E6</span></div>
          </div>
        </div>

        <!-- 2. Malicious URL Phish -->
        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Professional 32bit</span><span class="sub-os-date">16 October 2026, 10:51</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>🌐</span></div>
          <div><span class="sub-verdict-pill malicious">Malicious activity</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">https://east-noisy-equinox.glitch.me/quan.html</span><span class="sub-sample-type">Open in browser</span><div class="sub-tag-row"><span class="sub-tag">phishing</span></div></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">47A67730647DF272F926D9D68806F3FE</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">9BF7181C8126B402BA29CDDBC9E0BA3B70B33</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">878DFF7EE8F7629A8D244B260409687CD4D0716F15ECF405BB951E8AF4845697</span></div>
          </div>
        </div>

        <!-- 3. Clean List Manage -->
        <div class="sub-feed-row" onclick="showPage('report')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Professional 32bit</span><span class="sub-os-date">16 October 2026, 10:50</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>🌐</span></div>
          <div><span class="sub-verdict-pill clean">No threats detected</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">https://lastusbag.us8.list-manage.com/track/click?u=813199b62ad04fa127c...</span><span class="sub-sample-type">Open in browser</span></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">083E8565E4DDC68DDE57D12263EEEF30</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">85F5DA2AEDEE9BB8CE06B0F780F69C88FF62005D</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">6DEC71D19A4409E1E19CA25192F425516C8A5842873BABC57B8598133655E0FE</span></div>
          </div>
        </div>

        <!-- 4. Clean Track Banner -->
        <div class="sub-feed-row" onclick="showPage('report')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Professional 32bit</span><span class="sub-os-date">16 October 2026, 10:50</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>🌐</span></div>
          <div><span class="sub-verdict-pill clean">No threats detected</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">http://track.late-banner.co.uk/?xtl=12wnwvbn662lk6xyd3tcacco...</span><span class="sub-sample-type">Open in browser</span></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">28D2746A4D298C485E2C44D4F9666DE3</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">01CC58D72E25EEB6E1E196601654CDC801639F69</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">FCCA23B1B062C07F477568D246C1B5CCCBE1E90F36C0A597B9F00985E679220</span></div>
          </div>
        </div>

        <!-- 5. StealC PE -->
        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Professional 64bit</span><span class="sub-os-date">16 October 2026, 10:50</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>📄</span></div>
          <div><span class="sub-verdict-pill malicious">Malicious activity</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">cc8ccad038c4e93cfe60624963f058e7.exe</span><span class="sub-sample-type">PE32 executable (console) Intel 80386, for MS Windows</span><div class="sub-tag-row"><span class="sub-tag">stealc</span><span class="sub-tag">stealer</span></div></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">CC8CCAD038C4E93CFE60624963F058E7</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">6219F54E6F64A95DACE0ECBD9A244B8CBB51C49C</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">B8BBC14B448C298DFCD60BFF896C5DF2F0B66AF2A16B9CEA885A49F84893341B</span></div>
          </div>
        </div>

        <!-- 6. Exploit XLS -->
        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Professional 64bit</span><span class="sub-os-date">16 October 2026, 10:50</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>📄</span></div>
          <div><span class="sub-verdict-pill malicious">Malicious activity</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">九月声明 40981677.xls</span><span class="sub-sample-type">Composite Document File V2 Document, Little Endian</span><div class="sub-tag-row"><span class="sub-tag">opendir</span><span class="sub-tag">exploit</span><span class="sub-tag">cve-2017-11882</span><span class="sub-tag">loader</span></div></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">C1A75AFFE1C99A629A5FB483DF7359E9</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">86E4A29C68354C25CDA769698FDD189E9F2F14B1</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">649E9CC1261032E6098F64698B741E64342C159B29725AF71AFEB71183513AAD</span></div>
          </div>
        </div>

        <!-- 7. Mono/.Net Executable -->
        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Professional 64bit</span><span class="sub-os-date">16 October 2026, 10:50</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>📄</span></div>
          <div><span class="sub-verdict-pill malicious">Malicious activity</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">97437b99719190c5038f47cb5b2845b1.exe</span><span class="sub-sample-type">PE32 executable (GUI) Intel 80386 Mono/.Net assembly, for MS Windows</span></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">97437B99719190C5038F47CB5B2845B1</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">507E5F10B0F0123137CFEBD2DE6C01ED88FE8C04</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">E953C4140288FFCDF00E2E7E9D692BBB568332241D7DA606EBD0A44FBB4AB228</span></div>
          </div>
        </div>

        <!-- 8. IronChain Ransomware -->
        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 10 Professional 64bit</span><span class="sub-os-date">16 October 2026, 10:48</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>📄</span></div>
          <div><span class="sub-verdict-pill malicious">Malicious activity</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">IronChain.exe</span><span class="sub-sample-type">PE32+ executable (GUI) x86-64, for MS Windows</span><div class="sub-tag-row"><span class="sub-tag">ransomware</span><span class="sub-tag">ironchain</span><span class="sub-tag">evasion</span></div></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">2AC6CA0DD3CC83F5A12D12742D539FC9</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">7B811A42E20B387461A293817F0A8231908AB1C3</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">E5C4140288FFCDF00E2E7E9D692BBB568332241D7DA606EBD0A44FBB4AB228</span></div>
          </div>
        </div>

        <!-- 9. FormBook / XLoader Zip -->
        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Professional 32bit</span><span class="sub-os-date">16 October 2026, 10:45</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>📦</span></div>
          <div><span class="sub-verdict-pill malicious">Malicious activity</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">231016-jjh38ace7y_pw_infected.zip</span><span class="sub-sample-type">Zip archive data, at least v2.0 to extract</span><div class="sub-tag-row"><span class="sub-tag">formbook</span><span class="sub-tag">xloader</span><span class="sub-tag">stealer</span><span class="sub-tag">spyware</span></div></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">88306829A2127E52DA519557E2F981CA</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">2B949B6F47F1B1A48F47797AE5DF1AA2B6AF9C1</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">C884408C79368B169F61265DC1B04DF361AE4753D9B30585061C29F8C0F25493</span></div>
          </div>
        </div>

        <!-- 10. Clean Leoni Hotel -->
        <div class="sub-feed-row" onclick="showPage('report')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Professional 32bit</span><span class="sub-os-date">16 October 2026, 10:42</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>🌐</span></div>
          <div><span class="sub-verdict-pill clean">No threats detected</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">https://leonihotel.flazio.com/</span><span class="sub-sample-type">Open in browser</span></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">09AE91B9A95A2494124DB9A8F5451047</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">2205B2EA0F00A244F9EB655218C965DC119D03B</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">7BAEB3D8EF06C8AFD4A3555784A49435717D15D7CB7F38DD77647302580D5B6CA</span></div>
          </div>
        </div>

        <!-- 11. Suspicious SQL Installer -->
        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Professional 32bit</span><span class="sub-os-date">16 October 2026, 10:40</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>📄</span></div>
          <div><span class="sub-verdict-pill suspicious">Suspicious activity</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">SQLinFormSetupSSMS19.exe</span><span class="sub-sample-type">PE32 executable (GUI) Intel 80386, for MS Windows, UPX compressed</span></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">8AB2B2AFFBC5BCCC8A0F58F755C33B60</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">618081BB6CBD93CC83CCF8D7C638FFE2788AA7</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">BEE078A84E366F669AEF0E4D757EBE75EE4E6176F7C559A58873BCD71F8F43C6</span></div>
          </div>
        </div>

        <!-- 12. Suspicious Trading Portal -->
        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Professional 32bit</span><span class="sub-os-date">16 October 2026, 10:38</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>🌐</span></div>
          <div><span class="sub-verdict-pill suspicious">Suspicious activity</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">https://igmtradingfex.com/en/contact</span><span class="sub-sample-type">Open in browser</span></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">6959721D36D02F27AE99EF15C35EB1BD</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">A35C4140A382949E57D8EF8A7F29C413F8D5AF</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">962B18A375786D54D9F62EF372FD4E1C26007269B6B57BCE29F46B35E7DEB</span></div>
          </div>
        </div>

        <!-- 13. Clean XML Document -->
        <div class="sub-feed-row" onclick="showPage('report')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 7 Professional 32bit</span><span class="sub-os-date">16 October 2026, 10:35</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>📄</span></div>
          <div><span class="sub-verdict-pill clean">No threats detected</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">xml_292309_23_HK (1).xml</span><span class="sub-sample-type">UTF-8 Unicode text</span></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">AC18AB65AE6D12C46BE7D888B0345BF22</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">C844D452E0B2A8401B1BB74FC5BD9F2592797B1A7</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">1DF40452CB7FD1C8CD16B3589AF3FFE3896CA421DE2F9A039B57C0B9C5541CB8</span></div>
          </div>
        </div>

        <!-- 14. Win11 Malicious Dropper -->
        <div class="sub-feed-row" onclick="showPage('cockpit')">
          <div class="sub-os-cell">
            <div class="sub-os-logo"><svg viewBox="0 0 88 88" fill="#00a2e8"><path d="M0,0 L42,0 L42,42 L0,42 Z M46,0 L88,0 L88,42 L46,42 Z M0,46 L42,46 L42,88 L0,88 Z M46,46 L88,46 L88,88 L46,88 Z"/></svg></div>
            <div class="sub-os-meta"><span class="sub-os-name">Windows 11 Professional 64bit</span><span class="sub-os-date">16 October 2026, 10:30</span></div>
          </div>
          <div class="sub-status-icons"><span class="check-svg" style="color: #fff;">✔</span><span>📄</span></div>
          <div><span class="sub-verdict-pill malicious">Malicious activity</span></div>
          <div class="sub-sample-cell"><span class="sub-sample-name">invoice_oct2026_payload.exe</span><span class="sub-sample-type">PE32+ executable (GUI) x86-64, for MS Windows</span><div class="sub-tag-row"><span class="sub-tag">stealer</span><span class="sub-tag">lumma</span><span class="sub-tag">evasion</span></div></div>
          <div class="sub-hashes-cell">
            <div class="hash-line"><span class="hash-key">MD5:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">EE4089C5874B2A0F58129034E12F8912</span></div>
            <div class="hash-line"><span class="hash-key">SHA1:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">87123901A8482019482910394810294829102910</span></div>
            <div class="hash-line"><span class="hash-key">SHA256:</span><svg class="hash-copy" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="9" y="9" width="13" height="13" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg><span class="hash-val">0F89124018491029348102948102948102948102948102948102948102948102</span></div>
          </div>
        </div>
      </div>

      <div class="sub-pagination-strip">
        <div class="sub-pag-pill">
          <button class="sub-pag-btn">‹</button>
          <span>4 OF 154918</span>
          <button class="sub-pag-btn">›</button>
        </div>
      </div>
    </section>

    <!-- PAGE 3: LIVE SPLIT COCKPIT (16-Node Process Tree + 4 Network Tabs) -->
    <section class="ar-page cockpit-page" id="page-cockpit">
      <div class="cockpit-split-body">
        <!-- LEFT HALF: VM Live Screen + Network Telemetry Deck -->
        <div class="cockpit-left-deck">
          <!-- VM Live Display -->
          <div class="vm-live-screen">
            <div class="vm-ransom-wallpaper">
              <div class="ransom-big-text">YOUR SYSTEM HAS BEEN ENCRYPTED</div>

              <!-- Desktop Icons on Left -->
              <div class="vm-desktop-icons">
                <div class="desktop-icon-item"><span style="font-size: 22px;">🗑️</span><span>Recycle Bin</span></div>
                <div class="desktop-icon-item"><span style="font-size: 22px;">🧹</span><span>CCleaner</span></div>
                <div class="desktop-icon-item"><span style="font-size: 22px;">🌐</span><span>Microsoft Edge</span></div>
                <div class="desktop-icon-item"><span style="font-size: 22px;">📑</span><span>Adobe Acrobat</span></div>
                <div class="desktop-icon-item"><span style="font-size: 22px;">🦊</span><span>Firefox</span></div>
                <div class="desktop-icon-item"><span style="font-size: 22px;">🌍</span><span>Google Chrome</span></div>
                <div class="desktop-icon-item"><span style="font-size: 22px;">🟧</span><span>VLC player</span></div>
              </div>

              <!-- Windows 10 Notepad Simulation with Title Controls -->
              <div class="vm-notepad-window">
                <div class="notepad-titlebar">
                  <span>PLEASE_READ_ME.txt - Notepad</span>
                  <div class="notepad-title-controls">
                    <span>─</span>
                    <span>□</span>
                    <span>✕</span>
                  </div>
                </div>
                <div class="notepad-menubar">
                  <span>File</span><span>Edit</span><span>Format</span><span>View</span><span>Help</span>
                </div>
                <div class="notepad-body">
                  <p>YOUR DATA IS ENCRYPTED BY IRONCHAIN!</p>
                  <p>All your important files have been locked with strong encryption.</p>
                  <p>You cannot access them without our special tool.</p>
                  <br>
                  <p>To restore your files, you must make a payment in Bitcoin.</p>
                  <p>Amount: $1000 USD. The price doubles every 24 hours.</p>
                  <br>
                  <p>Follow the instructions on this site:</p>
                  <p style="color: #0066cc;">http://ironchaindecrypt7xfzq5tclm9jzpwp72uofgy2znkdswm54zb.onion</p>
                  <br>
                  <p>Your personal ID: 7RK0O324598PNOM</p>
                  <p>Your IP address: 192.168.100.8</p>
                  <p>Your location: Paris, France</p>
                  <br>
                  <p>We are monitoring your actions. Pay on time or lose everything!</p>
                </div>
              </div>

              <!-- Open Windows 10 Taskbar Context Menu -->
              <div class="vm-context-menu">
                <div class="ctx-item">Toolbars <span>›</span></div>
                <div class="ctx-item">Search <span>›</span></div>
                <div class="ctx-item">✓ Show Task View button</div>
                <div class="ctx-item">Show People on the taskbar</div>
                <div class="ctx-item">Show Windows Ink Workspace button</div>
                <div class="ctx-item">Show touch keyboard button</div>
                <div class="ctx-sep"></div>
                <div class="ctx-item" style="font-weight: 600;">Task Manager</div>
                <div class="ctx-sep"></div>
                <div class="ctx-item">✓ Lock the taskbar</div>
                <div class="ctx-item">Taskbar settings</div>
              </div>

              <!-- Bottom VM Screenshot Navigator Pill -->
              <div class="vm-floating-mouse-prompt">
                <span style="cursor: pointer;">◀</span>
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                  <rect x="5" y="2" width="14" height="20" rx="7"></rect>
                  <line x1="12" y1="6" x2="12" y2="10" stroke="#e74c3c" stroke-width="3"></line>
                </svg>
                <span style="cursor: pointer;">▶</span>
                <span>MOVE YOUR MOUSE TO VIEW SCREENSHOTS</span>
              </div>
            </div>

            <!-- Windows 10 Taskbar Strip -->
            <div class="win-taskbar-strip">
              <div style="display: flex; align-items: center; gap: 8px;">
                <span style="color: #00a2e8; font-size: 14px;">⊞</span>
                <span style="background: rgba(255,255,255,0.08); padding: 2px 8px; border-radius: 2px; font-family: var(--font-mono); font-size: 10px;">Type here to search</span>
                <span style="background: #11344e; padding: 2px 6px; border-radius: 2px; color: #fff;">PLEASE_READ_ME.txt</span>
              </div>
              <div style="display: flex; align-items: center; gap: 8px;">
                <span>ENG</span>
                <span>11:39 AM</span>
                <span>9/12/2026</span>
              </div>
            </div>
          </div>

          <!-- Lower Left Horizontal Network Telemetry Deck (4 Tabs) -->
          <div class="cockpit-network-panel">
            <div class="net-vertical-rail">
              <span class="net-vert-tab active" id="nvtab-net">NETWORK</span>
              <span class="net-vert-tab" id="nvtab-files">FILES</span>
              <span class="net-vert-tab" id="nvtab-debug">DEBUG</span>
            </div>

            <div class="net-panel-main">
              <div class="net-tabs-bar">
                <span style="cursor: pointer; color: #799ab8; font-size: 10px;">▲</span>
                <div class="net-tab-btn active" id="ntab-http" onclick="switchNetworkTab('http')">
                  <span>HTTP Requests</span>
                  <span class="net-count-pill">2354</span>
                </div>
                <div class="net-tab-btn" id="ntab-conn" onclick="switchNetworkTab('conn')">
                  <span>Connections</span>
                  <span class="net-count-pill">196</span>
                </div>
                <div class="net-tab-btn" id="ntab-dns" onclick="switchNetworkTab('dns')">
                  <span>DNS Requests</span>
                  <span class="net-count-pill">20</span>
                </div>
                <div class="net-tab-btn" id="ntab-threats" onclick="switchNetworkTab('threats')">
                  <span style="color: #ff7d86;">Network Threats</span>
                  <span class="net-count-pill" style="background: rgba(255,125,134,0.3); color: #ff7d86;">396</span>
                </div>
                <div style="margin-left: auto; display: flex; align-items: center; gap: 8px;">
                  <span style="font-size: 11px; color: #799ab8; cursor: pointer;">PCAP ▾</span>
                  <span style="font-size: 11px; color: #799ab8; cursor: pointer;">SSL Keys ▾</span>
                </div>
              </div>

              <div class="net-table-container">
                <!-- Tab 1: HTTP Table -->
                <table class="net-dense-table" id="net-table-http">
                  <thead>
                    <tr>
                      <th>Timeshift</th>
                      <th>Headers</th>
                      <th>Status</th>
                      <th>Rep</th>
                      <th>PID</th>
                      <th>Process name</th>
                      <th>CN</th>
                      <th>URL</th>
                      <th>Content</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr onclick="openNetworkStreamDrawer('http://www.microsoft.com/pkiops/crl/micropki.crl', 'GET', '200: OK', '408 b')">
                      <td>26845 ms</td>
                      <td>H1</td>
                      <td style="color: #00b894;">GET | 200: OK</td>
                      <td>✔</td>
                      <td>7696</td>
                      <td>SIHClient.exe</td>
                      <td>🇺🇸</td>
                      <td>http://www.microsoft.com/pkiops/crl/...</td>
                      <td style="color: #e67e22;">408 b other</td>
                    </tr>
                    <tr onclick="openNetworkStreamDrawer('http://ip-api.com/json/', 'GET', '200: OK', '308 b')">
                      <td>27949 ms</td>
                      <td>H1</td>
                      <td style="color: #00b894;">GET | 200: OK</td>
                      <td>✔</td>
                      <td>6832</td>
                      <td>IronChain.exe</td>
                      <td>🇺🇸</td>
                      <td>http://ip-api.com/json/</td>
                      <td style="color: #00d68f;">308 b text/data</td>
                    </tr>
                    <tr onclick="openNetworkStreamDrawer('http://103.224.182.251/gate.php', 'POST', 'No Response', '0 b')">
                      <td>31232 ms</td>
                      <td>H1</td>
                      <td style="color: #e74c3c;">POST | No Response</td>
                      <td>?</td>
                      <td>6832</td>
                      <td>IronChain.exe</td>
                      <td>🇦🇺</td>
                      <td>http://103.224.182.251/gate.php</td>
                      <td>-</td>
                    </tr>
                    <tr onclick="openNetworkStreamDrawer('http://103.224.182.251/beacon', 'GET', 'No Response', '0 b')">
                      <td>31235 ms</td>
                      <td>H1</td>
                      <td style="color: #e74c3c;">GET | No Response</td>
                      <td>?</td>
                      <td>6832</td>
                      <td>IronChain.exe</td>
                      <td>🇦🇺</td>
                      <td>http://103.224.182.251/beacon</td>
                      <td>-</td>
                    </tr>
                  </tbody>
                </table>

                <!-- Tab 2: TCP/UDP Connections Table -->
                <table class="net-dense-table" id="net-table-conn" style="display: none;">
                  <thead>
                    <tr>
                      <th>Timeshift</th>
                      <th>Protocol</th>
                      <th>Remote IP</th>
                      <th>Port</th>
                      <th>CN</th>
                      <th>Process name</th>
                      <th>PID</th>
                      <th>Bytes Sent / Recv</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr onclick="openNetworkStreamDrawer('tcp://103.224.182.251:8080', 'TCP_SYN', 'Established', '4.2 KB')">
                      <td>25102 ms</td>
                      <td>TCP</td>
                      <td>103.224.182.251</td>
                      <td>8080</td>
                      <td>🇦🇺</td>
                      <td>IronChain.exe</td>
                      <td>7540</td>
                      <td>1.2 KB / 3.0 KB</td>
                    </tr>
                    <tr onclick="openNetworkStreamDrawer('tcp://198.51.100.42:443', 'TLSv1.3', 'Closed', '12.8 KB')">
                      <td>28400 ms</td>
                      <td>TCP</td>
                      <td>198.51.100.42</td>
                      <td>443</td>
                      <td>🇺🇸</td>
                      <td>IronChain.exe</td>
                      <td>5256</td>
                      <td>5.4 KB / 7.4 KB</td>
                    </tr>
                  </tbody>
                </table>

                <!-- Tab 3: DNS Requests Table -->
                <table class="net-dense-table" id="net-table-dns" style="display: none;">
                  <thead>
                    <tr>
                      <th>Timeshift</th>
                      <th>Query Hostname</th>
                      <th>Type</th>
                      <th>Resolved IP / Answer</th>
                      <th>Status</th>
                      <th>Process name</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr onclick="openNetworkStreamDrawer('dns://pool.supportxmr.com', 'A', '198.51.100.42', 'NOERROR')">
                      <td>24010 ms</td>
                      <td>pool.supportxmr.com</td>
                      <td>A</td>
                      <td>198.51.100.42</td>
                      <td style="color: #00d68f;">NOERROR</td>
                      <td>IronChain.exe</td>
                    </tr>
                    <tr onclick="openNetworkStreamDrawer('dns://ip-api.com', 'A', '208.95.112.1', 'NOERROR')">
                      <td>27890 ms</td>
                      <td>ip-api.com</td>
                      <td>A</td>
                      <td>208.95.112.1</td>
                      <td style="color: #00d68f;">NOERROR</td>
                      <td>IronChain.exe</td>
                    </tr>
                  </tbody>
                </table>

                <!-- Tab 4: Network Threats (Suricata) Table -->
                <table class="net-dense-table" id="net-table-threats" style="display: none;">
                  <thead>
                    <tr>
                      <th>Timeshift</th>
                      <th>Class</th>
                      <th>PID</th>
                      <th>Process name</th>
                      <th>Message</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr onclick="openNetworkStreamDrawer('http://preponacrea.com', 'GET', '200: OK', '12 b')">
                      <td>1661 ms</td>
                      <td><span style="background: #e67e22; color: #fff; padding: 2px 6px; border-radius: 2px;">Possible Social Engineering Attempted</span></td>
                      <td>384</td>
                      <td>msedge.exe</td>
                      <td>PHISHING [ANY.RUN] Suspected Phishing Domain (preponacrea.com)</td>
                    </tr>
                    <tr onclick="openNetworkStreamDrawer('https://cloudflare.com', 'GET', '200: OK', '4 KB')">
                      <td>2644 ms</td>
                      <td><span style="background: #00a2e8; color: #fff; padding: 2px 6px; border-radius: 2px;">Not Suspicious Traffic</span></td>
                      <td>384</td>
                      <td>msedge.exe</td>
                      <td>INFO [ANY.RUN] Cloudflare turnstile CAPTCHA challenge</td>
                    </tr>
                    <tr onclick="openNetworkStreamDrawer('http://adobe-auth.com/est/js', 'GET', '200: OK', '14.2 KB')">
                      <td>9340 ms</td>
                      <td><span style="background: #e67e22; color: #fff; padding: 2px 6px; border-radius: 2px;">Possible Social Engineering Attempted</span></td>
                      <td>384</td>
                      <td>msedge.exe</td>
                      <td>PHISHING [ANY.RUN] Adobe-themed phishing campaign related URL (/est/js/) <span style="background: #00b0f0; color: #000; font-size: 9px; padding: 1px 4px; border-radius: 2px; font-weight: bold;">AI</span></td>
                    </tr>
                  </tbody>
                </table>
              </div>

              <!-- Network Stream Drawer Overlay -->
              <div class="net-stream-drawer" id="net-stream-drawer">
                <div style="display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #143554; padding-bottom: 8px; margin-bottom: 12px;">
                  <strong style="color: #fff; font-size: 13px;">Request ▴</strong>
                  <span class="drawer-close-btn" onclick="closeNetworkStreamDrawer()">✕</span>
                </div>
                <div style="font-family: var(--font-mono); font-size: 11px; display: flex; flex-direction: column; gap: 6px; color: #8bbdde;">
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Url ...........</span> <span id="nst-url" style="color: #fff;">http://103.224.182.251/gate.php</span></div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Protocol ......</span> HTTP/1.1</div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Method ........</span> <span id="nst-method" style="color: var(--ar-cyan);">POST</span></div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">User-Agent ....</span> Mozilla/5.0 (Windows NT 10.0; Win64; x64)</div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Host ..........</span> 103.224.182.251</div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Connection ....</span> Keep-Alive 📋</div>
                </div>

                <div style="border-top: 1px solid #143554; padding-top: 10px; margin-top: 14px; margin-bottom: 8px;">
                  <strong style="color: #fff; font-size: 13px;">Response ▴</strong>
                </div>
                <div style="font-family: var(--font-mono); font-size: 11px; display: flex; flex-direction: column; gap: 6px; color: #8bbdde;">
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Status code ...</span> <span id="nst-status" style="color: #00d68f;">200: OK</span></div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Content-Length </span> <span id="nst-len">14.2 KB</span></div>
                  <div><span style="color: #557899; width: 90px; display: inline-block;">Content-Type ..</span> application/octet-stream</div>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- RIGHT HALF: Threat Banner + Header + Histogram + 16-Node Process Tree -->
        <div class="cockpit-right-deck">
          <div class="threat-banner-top">
            <span>☢</span>
            <span>Malicious activity</span>
          </div>

          <div class="cockpit-analysis-header">
            <div class="header-os-badge">
              <svg viewBox="0 0 88 88" fill="#00a2e8"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg>
              <span class="header-os-label">Win10 64bit</span>
            </div>

            <div class="header-details-col">
              <div class="header-title-row">
                <h2>IronChain.exe <span style="font-size: 13px; color: #799ab8; cursor: pointer;">ⓘ</span></h2>
              </div>
              <div class="header-meta-strip">
                <span>MD5: 2AC6CA0DD3CC83F5A12D12742D539FC9</span>
                <span>| Start: 12.09.2026, 16:39</span>
                <span>| Total time: 187 s</span>
              </div>
              <div class="header-pills-row">
                <span class="header-pill">baidu-antivirus-sys</span>
                <span class="header-pill">vuln-driver</span>
                <span class="header-pill">ransomware</span>
                <span class="header-pill">ironchain</span>
                <span class="header-pill">smb</span>
                <span class="header-pill">evasion</span>
                <span class="header-pill">throttlestop-sys</span>
              </div>
              <div class="header-actions-row">
                <div class="header-indicators">
                  <span>🗂️</span><span>🛡️</span><span>🔑</span><span>⚙️</span><span>⚡</span><span>🪟</span><span>&lt;/&gt;</span><span>☣️</span><span>📡</span><span>💻</span>
                </div>
                <div class="header-btn-group">
                  <button class="hbtn">Results <span style="background: #f1c40f; color: #000; font-size: 9px; padding: 1px 3px; border-radius: 2px;">new</span></button>
                  <button class="hbtn">⬇ Get sample</button>
                  <button class="hbtn">🔄 Restart</button>
                </div>
              </div>
            </div>
          </div>

          <!-- Histogram Strip -->
          <div class="histogram-bar-strip">
            <div class="hist-cpu-wrap">
              <span style="color: #799ab8;">CPU</span>
              <div class="hist-bars">
                <div class="hbar" style="height: 6px;"></div>
                <div class="hbar" style="height: 10px;"></div>
                <div class="hbar yellow" style="height: 14px;"></div>
                <div class="hbar red" style="height: 12px;"></div>
                <div class="hbar yellow" style="height: 8px;"></div>
                <div class="hbar" style="height: 4px;"></div>
              </div>
            </div>
            <span style="color: #799ab8;">RAM: <strong style="color: #fff;">2.1 GB</strong></span>
          </div>

          <!-- Process Tab Bar -->
          <div class="proc-tab-bar">
            <div class="proc-tabs-left">
              <div class="ptab active">
                <span>Processes</span>
                <span style="color: var(--ar-cyan);">1070</span>
              </div>
              <div class="ptab">
                <span>Browser Data</span>
                <span style="background: #f1c40f; color: #000; font-size: 9px; padding: 1px 4px; border-radius: 2px;">0 new</span>
              </div>
              <div class="ptab">
                <span>Actions</span>
                <span style="background: #f1c40f; color: #000; font-size: 9px; padding: 1px 4px; border-radius: 2px;">5 beta</span>
              </div>
            </div>

            <div class="proc-filter-right">
              <input type="text" placeholder="Filter by PID or name">
              <label><input type="checkbox" checked style="accent-color: var(--ar-cyan);"> Only important</label>
            </div>
          </div>

          <!-- Warning Strip -->
          <div class="red-warning-strip">
            Lost connection with guest OS while task running
          </div>

          <!-- 16-Node Hierarchical Process Tree DAG -->
          <div class="proc-tree-viewport" id="proc-tree-list">
            <!-- 1. Root 7540 -->
            <div class="tree-row malicious tree-indent-0 selected" onclick="selectProcessRow(this, '7540', 'IronChain.exe', 'Malicious', '100', 'C:\\\\Users\\\\Admin\\\\AppData\\\\Local\\\\Temp\\\\IronChain.exe -silent -elevate')">
              <span class="tree-pid-badge">7540</span>
              <span class="tree-proc-name">IronChain.exe</span>
              <span class="tree-badge-pe">PE</span>
              <span class="sub-tag">generic</span>
              <span class="tree-cmd-preview">C:\\Users\\Admin\\AppData\\Local\\Temp\\IronChain.exe</span>
              <div class="tree-counters"><span>📁 734</span><span>🔑 38</span><span>⚙️ 24</span></div>
            </div>

            <!-- 2. Child 5260 -->
            <div class="tree-row malicious tree-indent-1" onclick="selectProcessRow(this, '5260', 'IronChain.exe', 'Malicious', '98', 'C:\\\\Users\\\\Admin\\\\Desktop\\\\IronChain.exe --daemon')">
              <span class="tree-branch-symbol">└──</span>
              <span class="tree-pid-badge">5260</span>
              <span class="tree-proc-name">IronChain.exe</span>
              <span class="tree-badge-pe">PE</span>
              <span class="tree-cmd-preview">C:\\Users\\Admin\\Desktop\\IronChain.exe --daemon</span>
              <div class="tree-counters"><span>📁 2k</span><span>🔑 875</span><span>⚙️ 79</span></div>
            </div>

            <!-- 3. Child 5256 -->
            <div class="tree-row malicious tree-indent-2" onclick="selectProcessRow(this, '5256', 'IronChain.exe', 'Malicious', '95', 'C:\\\\Users\\\\Admin\\\\Desktop\\\\IronChain.exe --payload')">
              <span class="tree-branch-symbol">└──</span>
              <span class="tree-pid-badge">5256</span>
              <span class="tree-proc-name">IronChain.exe</span>
              <span class="tree-badge-pe">PE</span>
              <span class="tree-cmd-preview">C:\\Users\\Admin\\Desktop\\IronChain.exe</span>
              <div class="tree-counters"><span>📁 840</span><span>🔑 120</span><span>⚙️ 28</span></div>
            </div>

            <!-- 4. Scheduled Task Creator 2288 -->
            <div class="tree-row suspicious tree-indent-3" onclick="selectProcessRow(this, '2288', 'cmd.exe', 'Suspicious', '75', 'cmd.exe /c \\\"schtasks /create /tn \\\"IronChain_SYSTEM\\\" /tr C:\\\\Users\\\\Admin\\\\IronChain.exe\\\"')">
              <span class="tree-branch-symbol">├──</span>
              <span class="tree-pid-badge">2288</span>
              <span class="tree-proc-name">cmd.exe</span>
              <span class="tree-cmd-preview">/c "schtasks /create /tn \"IronChain_SYSTEM\"..."</span>
              <div class="tree-counters"><span>📁 108</span><span>🔑 41</span><span>⚙️ 11</span></div>
            </div>

            <!-- 5. Conhost 1632 -->
            <div class="tree-row tree-indent-4" onclick="selectProcessRow(this, '1632', 'conhost.exe', 'Clean', '10', '\\\\??\\\\C:\\\\Windows\\\\system32\\\\conhost.exe 0xffffffff -ForceV1')">
              <span class="tree-branch-symbol">├──</span>
              <span class="tree-pid-badge">1632</span>
              <span class="tree-proc-name">conhost.exe</span>
              <span class="tree-cmd-preview">0xffffffff -ForceV1</span>
              <div class="tree-counters"><span>📁 37</span><span>🔑 73</span><span>⚙️ 20</span></div>
            </div>

            <!-- 6. schtasks 4968 -->
            <div class="tree-row suspicious tree-indent-4" onclick="selectProcessRow(this, '4968', 'schtasks.exe', 'Suspicious', '65', 'schtasks.exe /create /tn \\\"IronChain_SYSTEM\\\" /tr C:\\\\Users\\\\Admin\\\\IronChain.exe')">
              <span class="tree-branch-symbol">└──</span>
              <span class="tree-pid-badge">4968</span>
              <span class="tree-proc-name">schtasks.exe</span>
              <span class="tree-cmd-preview">/create /tn "IronChain_SYSTEM"</span>
              <div class="tree-counters"><span>📁 245</span><span>🔑 45</span><span>⚙️ 19</span></div>
            </div>

            <!-- 7. schtasks runner 4788 -->
            <div class="tree-row suspicious tree-indent-3" onclick="selectProcessRow(this, '4788', 'cmd.exe', 'Suspicious', '80', 'cmd.exe /c \\\"schtasks /run /tn \\\"IronChain_SYSTEM\\\"\\\"')">
              <span class="tree-branch-symbol">├──</span>
              <span class="tree-pid-badge">4788</span>
              <span class="tree-proc-name">cmd.exe</span>
              <span class="tree-cmd-preview">/c "schtasks /run /tn \"IronChain_SYSTEM\""</span>
              <div class="tree-counters"><span>📁 107</span><span>🔑 41</span><span>⚙️ 11</span></div>
            </div>

            <!-- 8. Conhost 7324 -->
            <div class="tree-row tree-indent-4" onclick="selectProcessRow(this, '7324', 'conhost.exe', 'Clean', '10', 'conhost.exe 0xffffffff -ForceV1')">
              <span class="tree-branch-symbol">└──</span>
              <span class="tree-pid-badge">7324</span>
              <span class="tree-proc-name">conhost.exe</span>
              <span class="tree-cmd-preview">0xffffffff -ForceV1</span>
              <div class="tree-counters"><span>📁 37</span><span>🔑 73</span><span>⚙️ 20</span></div>
            </div>

            <!-- 9. schtasks 5108 -->
            <div class="tree-row suspicious tree-indent-3" onclick="selectProcessRow(this, '5108', 'schtasks.exe', 'Suspicious', '70', 'schtasks.exe /run /tn \\\"IronChain_SYSTEM\\\"')">
              <span class="tree-branch-symbol">├──</span>
              <span class="tree-pid-badge">5108</span>
              <span class="tree-proc-name">schtasks.exe</span>
              <span class="tree-cmd-preview">/run /tn "IronChain_SYSTEM"</span>
              <div class="tree-counters"><span>📁 125</span><span>🔑 45</span><span>⚙️ 18</span></div>
            </div>

            <!-- 10. Shadow Copy Destroyer 6144 -->
            <div class="tree-row malicious tree-indent-3" onclick="selectProcessRow(this, '6144', 'vssadmin.exe', 'Malicious', '96', 'vssadmin.exe delete shadows /all /quiet')">
              <span class="tree-branch-symbol">├──</span>
              <span class="tree-pid-badge">6144</span>
              <span class="tree-proc-name">vssadmin.exe</span>
              <span class="tree-cmd-preview">delete shadows /all /quiet</span>
              <div class="tree-counters"><span>📁 310</span><span>🔑 12</span><span>⚙️ 8</span></div>
            </div>

            <!-- 11. Conhost 6192 -->
            <div class="tree-row tree-indent-4" onclick="selectProcessRow(this, '6192', 'conhost.exe', 'Clean', '10', 'conhost.exe 0xffffffff -ForceV1')">
              <span class="tree-branch-symbol">└──</span>
              <span class="tree-pid-badge">6192</span>
              <span class="tree-proc-name">conhost.exe</span>
              <span class="tree-cmd-preview">0xffffffff -ForceV1</span>
              <div class="tree-counters"><span>📁 37</span><span>🔑 73</span><span>⚙️ 20</span></div>
            </div>

            <!-- 12. BCDedit Ignore Failures 6832 -->
            <div class="tree-row malicious tree-indent-3" onclick="selectProcessRow(this, '6832', 'bcdedit.exe', 'Malicious', '92', 'bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures')">
              <span class="tree-branch-symbol">├──</span>
              <span class="tree-pid-badge">6832</span>
              <span class="tree-proc-name">bcdedit.exe</span>
              <span class="tree-cmd-preview">/set {default} bootstatuspolicy ignoreallfailures</span>
              <div class="tree-counters"><span>📁 42</span><span>🔑 19</span><span>⚙️ 6</span></div>
            </div>

            <!-- 13. BCDedit Recovery Disabled 6876 -->
            <div class="tree-row malicious tree-indent-3" onclick="selectProcessRow(this, '6876', 'bcdedit.exe', 'Malicious', '94', 'bcdedit.exe /set {default} recoveryenabled no')">
              <span class="tree-branch-symbol">├──</span>
              <span class="tree-pid-badge">6876</span>
              <span class="tree-proc-name">bcdedit.exe</span>
              <span class="tree-cmd-preview">/set {default} recoveryenabled no</span>
              <div class="tree-counters"><span>📁 42</span><span>🔑 21</span><span>⚙️ 6</span></div>
            </div>

            <!-- 14. WBAdmin Backup Catalog Wipe 7104 -->
            <div class="tree-row malicious tree-indent-3" onclick="selectProcessRow(this, '7104', 'wbadmin.exe', 'Malicious', '95', 'wbadmin.exe delete catalog -quiet')">
              <span class="tree-branch-symbol">├──</span>
              <span class="tree-pid-badge">7104</span>
              <span class="tree-proc-name">wbadmin.exe</span>
              <span class="tree-cmd-preview">delete catalog -quiet</span>
              <div class="tree-counters"><span>📁 88</span><span>🔑 15</span><span>⚙️ 7</span></div>
            </div>

            <!-- 15. Injected PowerShell Stager 7248 -->
            <div class="tree-row malicious tree-indent-3" onclick="selectProcessRow(this, '7248', 'powershell.exe', 'Malicious', '99', 'powershell.exe -enc VwByAGkAdABlAC0ASABvAHMAdAA...')">
              <span class="tree-branch-symbol">├──</span>
              <span class="tree-pid-badge">7248</span>
              <span class="tree-proc-name">powershell.exe</span>
              <span class="tree-cmd-preview">-enc VwByAGkAdABlAC0ASABvAHMAdAA...</span>
              <div class="tree-counters"><span>📁 412</span><span>🔑 105</span><span>⚙️ 34</span></div>
            </div>

            <!-- 16. Conhost 7892 -->
            <div class="tree-row tree-indent-4" onclick="selectProcessRow(this, '7892', 'conhost.exe', 'Clean', '10', 'conhost.exe 0xffffffff -ForceV1')">
              <span class="tree-branch-symbol">└──</span>
              <span class="tree-pid-badge">7892</span>
              <span class="tree-proc-name">conhost.exe</span>
              <span class="tree-cmd-preview">0xffffffff -ForceV1</span>
              <div class="tree-counters"><span>📁 37</span><span>🔑 73</span><span>⚙️ 20</span></div>
            </div>
          </div>

          <!-- Process Details Drawer Overlay -->
          <div class="proc-details-drawer active" id="proc-details-drawer">
            <div class="pdrawer-header">
              <div class="pdrawer-header-left">
                <span>Process details ID <span id="pdr-pid">7540</span></span>
                <span id="pdr-verdict" style="color: #e74c3c;">Malicious</span>
              </div>
              <span class="drawer-close-btn" onclick="closeProcessDrawer()">✕</span>
            </div>

            <div class="pdrawer-body-grid">
              <div>
                <h3 style="color: #fff; font-size: 18px; display: flex; align-items: center; gap: 8px;">
                  <span id="pdr-exe">IronChain.exe</span>
                  <span style="background: var(--ar-cyan); color: #000; font-size: 10px; font-weight: 800; padding: 1px 5px; border-radius: 2px;">AI</span>
                </h3>
                <div style="font-size: 12px; color: #79a6cb; margin-top: 6px; display: flex; gap: 16px;">
                  <span>Username: <strong style="color: #fff;">admin</strong></span>
                  <span>Start: <strong style="color: #fff;">+156ms</strong></span>
                  <span>Indicators: ☣️ ⇆ 🛠️ 📄</span>
                </div>
                <div class="pdrawer-cmd-box" id="pdr-cmd">
                  C:\\Users\\Admin\\AppData\\Local\\Temp\\IronChain.exe -silent -elevate
                </div>
              </div>

              <div class="pdrawer-circular-gauge" id="pdr-gauge-border">
                <div class="pdrawer-gauge-num">
                  <span id="pdr-score" style="font-size: 34px; font-weight: 900; color: #fff;">100</span>
                  <span>OUT OF 100</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- Global Bottom Bar -->
      <footer class="cockpit-bottom-bar">
        <div class="cbar-left">
          <span class="cbar-info-btn">Info</span>
          <span style="font-family: var(--font-mono); color: #a4c4e0;">[3948] IronChain.exe compiled with Chinese language support</span>
        </div>
        <div class="cbar-right">
          <span>Your current status: <span class="cbar-ally-pill">Ally</span></span>
          <span>| License expires: Nov 14, 2026</span>
          <span>👍</span>
        </div>
      </footer>
    </section>

    <!-- PAGE 4: ANALYSIS REPORT (1:1 with tier1_report.png) -->
    <section class="ar-page report-screen" id="page-report">
      <div class="report-paper-card">
        <div class="report-top-bar">
          <div style="display: flex; align-items: center; gap: 8px;">
            <svg class="ar-logo-mark" viewBox="0 0 100 100">
              <polygon points="15,10 85,50 15,90" fill="none" stroke="#00a2e8" stroke-width="8"/>
              <polygon points="25,25 70,50 25,75" fill="#00a2e8" opacity="0.35"/>
              <polygon points="40,35 70,50 40,65" fill="#00a2e8"/>
            </svg>
            <div style="font-size: 20px; font-weight: 800; color: #1a202c;">
              <span>ANY</span><span style="color: #00a2e8;">.</span><span>RUN</span>
            </div>
          </div>

          <div class="report-nav-tabs">
            <span class="active">Analysis result</span>
            <span>Submitted object</span>
            <span>AI Summary</span>
            <span>AI Recommendations</span>
            <span>IOCs</span>
            <span>MITRE ATT&CK</span>
          </div>

          <div style="display: flex; gap: 12px; font-size: 16px; color: #4a5568;">
            <span style="cursor: pointer;">🖨️</span>
            <span style="cursor: pointer;">📥</span>
          </div>
        </div>

        <div class="report-os-summary-box">
          <div><strong>Analysis date (UTC):</strong> 26 October 2026, 06:10</div>
          <div><strong>VM's OS:</strong> Windows 10 Professional (build: 19044, 64 bit)</div>
        </div>

        <div>
          <div class="report-section-title">
            <span>Analysis result</span>
            <label style="font-size: 12px; font-weight: normal; color: #718096;"><input type="checkbox" checked> Add for printing</label>
          </div>
          <div style="margin-top: 14px; display: flex; flex-direction: column; gap: 8px; font-size: 13px;">
            <div><strong>Threat level:</strong> <span class="sub-verdict-pill malicious" style="margin-left: 8px;">Malicious activity</span></div>
            <div><strong>Tags:</strong>
              <span class="sub-tag" style="background: #edf2f7; color: #4a5568; margin-left: 6px;">brand-adobe</span>
              <span class="sub-tag" style="background: #edf2f7; color: #4a5568;">phishing</span>
              <span class="sub-tag" style="background: #edf2f7; color: #4a5568;">phish-img</span>
              <span class="sub-tag" style="background: #edf2f7; color: #4a5568;">pdf-secudoc</span>
              <span class="sub-tag" style="background: #edf2f7; color: #4a5568;">obfuscated-js</span>
              <span class="sub-tag" style="background: #edf2f7; color: #4a5568;">oauth-ms-phish</span>
              <span class="sub-tag" style="background: #edf2f7; color: #4a5568;">skyw4lker</span>
            </div>
            <div><strong>Full analysis:</strong> <a href="#" style="color: #00a2e8; margin-left: 8px;">https://app.any.run/tasks/2573e1ee-34b0-4ca5-9209-fa16decac7d6</a></div>
          </div>
        </div>

        <div>
          <div class="report-section-title">
            <span>Submitted object</span>
            <label style="font-size: 12px; font-weight: normal; color: #718096;"><input type="checkbox" checked> Add for printing</label>
          </div>
          <div style="margin-top: 14px; font-size: 12.5px; font-family: var(--font-mono); display: flex; flex-direction: column; gap: 6px;">
            <div><strong>Main analyzed object:</strong> https://acrobat.adobe.com/id/urn:aaid:sc:US:c33b54e8-698d-4f86-a8cc-f3a710bcf8ff</div>
            <div><strong>MD5:</strong> 2EBF3E43B2BCD32DA8234CF9B759DD76</div>
            <div><strong>SHA1:</strong> 44B5F47CAAF45299B737F3E85D868CDD87A4B87F</div>
            <div><strong>SHA256:</strong> EDDA1ED37F106FBC57778067CE1265CF3B6E6992F2E6BF0604B34A1C838C7B73</div>
          </div>
        </div>

        <div>
          <div class="report-section-title">
            <span>AI Summary</span>
            <label style="font-size: 12px; font-weight: normal; color: #718096;"><input type="checkbox" checked> Add for printing</label>
          </div>
          <div style="margin-top: 14px; font-size: 13px; line-height: 1.6; color: #2d3748;">
            <strong>Analytical classification</strong>
            <ul style="margin-left: 20px; margin-top: 6px;">
              <li><strong>Description:</strong> Phishing-themed PDF document with Adobe branding detected.</li>
              <li><strong>Tags & interpretation:</strong>
                <ul style="margin-left: 20px; margin-top: 4px;">
                  <li>phish-img: Image commonly used in phishing-themed documents was detected.</li>
                  <li>pdf-secudoc: PDF-related signal.</li>
                  <li>brand-adobe: Brand Adobe signal.</li>
                </ul>
              </li>
            </ul>
          </div>
        </div>
      </div>
    </section>

  </main>

  <!-- ========================================================
       MODAL: NEW TASK DETONATION (1:1 with sandbox-environments.png)
       ======================================================== -->
  <div class="ar-modal-overlay" id="ar-modal" onclick="closeDetonationModal(event)">
    <div class="ar-modal-card" onclick="event.stopPropagation()">
      <!-- Top Modal Bar -->
      <div class="modal-top-tabs">
        <div class="m-tabs-left">
          <div class="m-tab-item active">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="2" y1="12" x2="22" y2="12"></line>
              <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path>
            </svg>
            <span>Deep analysis</span>
          </div>
          <div class="m-tab-item" style="color: var(--ar-text-dim);">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="12" y1="16" x2="12" y2="12"></line>
              <line x1="12" y1="8" x2="12.01" y2="8"></line>
            </svg>
            <span>Safebrowsing</span>
            <span class="beta-badge-gold">beta</span>
          </div>
        </div>

        <div class="m-tabs-right">
          <label style="display: flex; align-items: center; gap: 6px; cursor: pointer;">
            <input type="checkbox" checked style="accent-color: var(--ar-cyan);"> New VM video streaming <span class="beta-badge-gold">beta</span>
          </label>
          <span style="cursor: pointer;">❓</span>
          <span onclick="closeDetonationModal()" style="cursor: pointer; font-size: 18px; font-weight: bold;">✕</span>
        </div>
      </div>

      <!-- Mode & Analyses Bar -->
      <div class="modal-subheader">
        <div style="display: flex; align-items: center; gap: 12px;">
          <span style="font-weight: 700; color: #fff;">Mode</span>
          <div class="mode-pill-toggle">
            <span class="mode-btn" id="mbtn-simple" onclick="setDetonationMode('simple')">Simple mode</span>
            <span class="mode-btn active" id="mbtn-pro" onclick="setDetonationMode('pro')">Pro mode</span>
          </div>
        </div>
        <div>
          <span>Analyses: <strong style="color: #fff;">Private ∞</strong> | <span style="color: var(--ar-text-dim);">Public ∞</span></span>
        </div>
      </div>

      <!-- 2-Column Body -->
      <div class="modal-2col-body">
        <!-- Left Column: Upload & Options -->
        <div class="m-col-card">
          <div class="m-field-title">URL or file upload</div>
          <div class="m-upload-dropzone">
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <span style="font-size: 11px; color: #79a6cb;" id="m-drop-hint">Type or copy URL</span>
              <span style="cursor: pointer; font-size: 12px;">✕</span>
            </div>
            <input type="text" id="m-url-input" placeholder="URL here" style="background: #061524; border: 1px solid #14466b; border-radius: 3px; padding: 6px 10px; color: #fff; font-size: 12px; outline: none;">
            <div style="display: flex; align-items: center; justify-content: space-between; font-size: 11px; color: var(--ar-text-secondary); padding-top: 4px;">
              <label><input type="radio" checked name="m-open" onchange="document.getElementById('m-url-input').placeholder='URL here'; document.getElementById('m-drop-hint').innerText='Type or copy URL'"> Open in browser</label>
              <label><input type="radio" name="m-open" onchange="document.getElementById('m-url-input').placeholder='Drag malware binary or paste path'; document.getElementById('m-drop-hint').innerText='Drag a file here'"> Download file and start</label>
            </div>
          </div>

          <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px;">
            <div>
              <div class="m-field-title" style="margin-bottom: 4px;">Start object from</div>
              <select class="m-select-input">
                <option>Temp directory</option>
                <option>Desktop</option>
                <option>Downloads</option>
              </select>
            </div>
            <div>
              <div class="m-field-title" style="margin-bottom: 4px;">Open in browser</div>
              <select class="m-select-input">
                <option>Microsoft Edge</option>
                <option>Google Chrome</option>
                <option>Mozilla Firefox</option>
              </select>
            </div>
          </div>

          <div>
            <div class="m-field-title" style="margin-bottom: 4px;">Command line</div>
            <input type="text" class="m-select-input" value="Type or choose a preset">
          </div>

          <div>
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
              <span class="m-field-title">Duration, sec</span>
              <strong style="color: #fff; font-family: var(--font-mono); font-size: 16px;" id="modal-duration-val">1104</strong>
            </div>
            <input type="range" min="10" max="1200" value="1104" id="modal-duration-slider" oninput="document.getElementById('modal-duration-val').innerText = this.value" style="width: 100%; accent-color: var(--ar-cyan);">
            <div style="display: flex; justify-content: space-between; font-size: 10px; font-family: var(--font-mono); color: var(--ar-text-dim); margin-top: 2px;">
              <span>10</span>
              <span>300</span>
              <span>600</span>
              <span>900</span>
              <span>1200</span>
            </div>
          </div>

          <!-- Network Options -->
          <div id="m-pro-network" style="border-top: 1px solid #14466b; padding-top: 10px;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
              <span class="m-field-title">Network</span>
              <span style="color: #00d68f; font-size: 11px; font-weight: 700;">● Connected</span>
            </div>
            <div style="display: flex; gap: 16px; font-size: 11px; color: #fff; margin-bottom: 8px;">
              <label><input type="checkbox" checked style="accent-color: var(--ar-cyan);"> HTTPS MITM PROXY</label>
              <label><input type="checkbox" style="accent-color: var(--ar-cyan);"> Fake net</label>
            </div>
            <div style="font-size: 11px; color: var(--ar-text-dim);">
              <span>Route internet traffic through (optional):</span>
              <div style="display: flex; gap: 10px; margin-top: 4px;">
                <label><input type="checkbox"> Route via TOR</label>
                <label><input type="checkbox"> Residential proxy</label>
                <label><input type="checkbox"> User VPN (0/100)</label>
              </div>
            </div>
          </div>
        </div>

        <!-- Right Column: Operating System Accordion -->
        <div class="m-col-card">
          <div class="m-field-title">Operating system</div>

          <!-- Windows Group -->
          <div class="os-accordion-box">
            <div class="os-accordion-header" onclick="toggleAccordion('os-grp-win')">
              <div style="display: flex; align-items: center; gap: 8px;">
                <svg width="18" height="18" viewBox="0 0 88 88" fill="#00a2e8"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg>
                <span>Windows 10 (64 bit)</span>
              </div>
              <span id="arr-win">▲</span>
            </div>
            <div class="os-tile-list" id="os-grp-win">
              <div class="os-tile selected" onclick="selectOsTile(this)">
                <span class="os-tile-icon"><svg width="16" height="16" viewBox="0 0 88 88" fill="#00a2e8"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></span>
                <span>Windows 10 (64 bit)</span>
              </div>
              <div class="os-tile" onclick="selectOsTile(this)">
                <span class="os-tile-icon"><svg width="16" height="16" viewBox="0 0 88 88" fill="#75b2dd"><path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z"/></svg></span>
                <span>Windows 11 (64 bit)</span>
              </div>
            </div>
          </div>

          <!-- Server Group -->
          <div>
            <div class="os-category-title" onclick="toggleAccordion('os-grp-server')">
              <span>Server</span>
              <span id="arr-server">▲</span>
            </div>
            <div class="os-category-content" id="os-grp-server">
              <div class="os-tile" style="border: 1px solid #14466b; border-radius: 4px;" onclick="selectOsTile(this)">
                <span class="os-tile-icon">🖧</span>
                <span style="flex: 1;">Windows Server 2025 (64 bit)</span>
                <span style="background: #f1c40f; color: #000; font-size: 9px; font-weight: 800; padding: 1px 4px; border-radius: 2px;">new</span>
              </div>
            </div>
          </div>

          <!-- macOS Group -->
          <div>
            <div class="os-category-title" onclick="toggleAccordion('os-grp-mac')">
              <span>macOS</span>
              <span id="arr-mac">▲</span>
            </div>
            <div class="os-category-content" id="os-grp-mac">
              <div class="os-tile" style="border: 1px solid #14466b; border-radius: 4px;" onclick="selectOsTile(this)">
                <span class="os-tile-icon">🍏</span>
                <span style="flex: 1;">macOS Sequoia (ARM, 64 bit)</span>
                <span class="beta-badge-gold">beta</span>
              </div>
            </div>
          </div>

          <!-- Linux Group -->
          <div>
            <div class="os-category-title" onclick="toggleAccordion('os-grp-linux')">
              <span>Linux</span>
              <span id="arr-linux">▲</span>
            </div>
            <div class="os-category-content" id="os-grp-linux">
              <div class="os-tile" style="border: 1px solid #14466b; border-radius: 4px;" onclick="selectOsTile(this)">
                <span class="os-tile-icon">🌀</span>
                <span>Debian 12.2 (ARM, 64 bit)</span>
              </div>
              <div class="os-tile" style="border: 1px solid #14466b; border-radius: 4px;" onclick="selectOsTile(this)">
                <span class="os-tile-icon">⭕</span>
                <span>Ubuntu 22.04.2 (64 bit)</span>
              </div>
            </div>
          </div>

          <!-- Android Group -->
          <div>
            <div class="os-category-title" onclick="toggleAccordion('os-grp-droid')">
              <span>Android</span>
              <span id="arr-droid">▲</span>
            </div>
            <div class="os-category-content" id="os-grp-droid">
              <div class="os-tile" style="border: 1px solid #14466b; border-radius: 4px;" onclick="selectOsTile(this)">
                <span class="os-tile-icon">🤖</span>
                <span>Android 14 (ARM, 64 bit)</span>
              </div>
            </div>
          </div>

          <!-- Privacy -->
          <div style="border-top: 1px solid #14466b; padding-top: 10px;">
            <div style="display: flex; justify-content: space-between; align-items: center;">
              <span class="m-field-title">Privacy</span>
              <div style="display: flex; gap: 10px; font-size: 11px;">
                <label><input type="radio" name="priv"> Only me</label>
                <label><input type="radio" name="priv"> Team</label>
                <label><input type="radio" checked name="priv"> Who has a link</label>
                <label><input type="radio" name="priv"> Public</label>
              </div>
            </div>
            <div style="margin-top: 8px; font-size: 11px; color: var(--ar-text-dim);">
              <label><input type="checkbox" checked style="accent-color: var(--ar-cyan);"> The report will be deleted in <strong>2 weeks ▾</strong></label>
            </div>
          </div>

          <!-- Emerald Green Split CTA -->
          <button class="m-bottom-split-btn" onclick="closeDetonationModal(); showPage('cockpit');">
            <div class="m-btn-main">
              <span>🛡️</span>
              <span>Run a private analysis</span>
            </div>
            <div class="m-btn-auto">
              <span>🪄</span>
              <span>Auto</span>
            </div>
          </button>
        </div>
      </div>
    </div>
  </div>

  <script>
    function showPage(pageName) {
      document.querySelectorAll('.ar-page').forEach(p => p.classList.remove('active'));
      document.querySelectorAll('.ar-nav-item').forEach(i => i.classList.remove('active'));

      const rail = document.getElementById('main-rail');

      if (pageName === 'welcome') {
        document.getElementById('page-welcome').classList.add('active');
        rail.classList.remove('collapsed');
      } else if (pageName === 'submissions') {
        document.getElementById('page-submissions').classList.add('active');
        document.getElementById('nav-submissions').classList.add('active');
        rail.classList.add('collapsed');
      } else if (pageName === 'cockpit') {
        document.getElementById('page-cockpit').classList.add('active');
        document.getElementById('nav-cockpit').classList.add('active');
        rail.classList.add('collapsed');
      } else if (pageName === 'report') {
        document.getElementById('page-report').classList.add('active');
        document.getElementById('nav-reports').classList.add('active');
        rail.classList.remove('collapsed');
      }
    }

    function toggleFilterFlyout() {
      const flyout = document.getElementById('sub-filter-flyout');
      const toggle = document.getElementById('sub-funnel-toggle');
      flyout.classList.toggle('active');
      toggle.classList.toggle('active');
    }

    function filterSubmissions() {
      const query = document.getElementById('sub-filter-input').value.toLowerCase();
      document.querySelectorAll('.sub-feed-row').forEach(row => {
        const text = row.innerText.toLowerCase();
        row.style.display = text.includes(query) ? 'grid' : 'none';
      });
    }

    function switchNetworkTab(tabName) {
      document.querySelectorAll('.net-tab-btn').forEach(b => b.classList.remove('active'));
      document.getElementById('ntab-' + tabName).classList.add('active');

      document.getElementById('net-table-http').style.display = tabName === 'http' ? 'table' : 'none';
      document.getElementById('net-table-conn').style.display = tabName === 'conn' ? 'table' : 'none';
      document.getElementById('net-table-dns').style.display = tabName === 'dns' ? 'table' : 'none';
      document.getElementById('net-table-threats').style.display = tabName === 'threats' ? 'table' : 'none';
    }

    function selectProcessRow(el, pid, exe, verdict, score, cmd) {
      document.querySelectorAll('.tree-row').forEach(r => r.classList.remove('selected'));
      el.classList.add('selected');

      document.getElementById('pdr-pid').innerText = pid;
      document.getElementById('pdr-exe').innerText = exe;
      document.getElementById('pdr-verdict').innerText = verdict;
      document.getElementById('pdr-score').innerText = score;
      document.getElementById('pdr-cmd').innerText = cmd;

      const verdictEl = document.getElementById('pdr-verdict');
      const gaugeEl = document.getElementById('pdr-gauge-border');

      if (verdict === 'Malicious') {
        verdictEl.style.color = '#e74c3c';
        gaugeEl.style.borderColor = '#ff5252';
      } else if (verdict === 'Suspicious') {
        verdictEl.style.color = '#e67e22';
        gaugeEl.style.borderColor = '#f39c12';
      } else {
        verdictEl.style.color = '#00b894';
        gaugeEl.style.borderColor = '#00d68f';
      }

      document.getElementById('proc-details-drawer').classList.add('active');
    }

    function closeProcessDrawer() {
      document.getElementById('proc-details-drawer').classList.remove('active');
    }

    function openNetworkStreamDrawer(url, method, status, len) {
      document.getElementById('nst-url').innerText = url;
      document.getElementById('nst-method').innerText = method;
      document.getElementById('nst-status').innerText = status;
      document.getElementById('nst-len').innerText = len;
      document.getElementById('net-stream-drawer').classList.add('active');
    }

    function closeNetworkStreamDrawer() {
      document.getElementById('net-stream-drawer').classList.remove('active');
    }

    function openDetonationModal() {
      document.getElementById('ar-modal').classList.add('active');
    }

    function closeDetonationModal(event) {
      if (event && event.target && event.target.id !== 'ar-modal') return;
      document.getElementById('ar-modal').classList.remove('active');
    }

    function setDetonationMode(mode) {
      document.getElementById('mbtn-simple').classList.toggle('active', mode === 'simple');
      document.getElementById('mbtn-pro').classList.toggle('active', mode === 'pro');
      document.getElementById('m-pro-network').style.display = mode === 'simple' ? 'none' : 'block';
    }

    function toggleAccordion(id) {
      const el = document.getElementById(id);
      const isHidden = el.style.display === 'none';
      el.style.display = isHidden ? 'flex' : 'none';
    }

    function selectOsTile(el) {
      document.querySelectorAll('.os-tile').forEach(t => t.classList.remove('selected'));
      el.classList.add('selected');
    }

    window.addEventListener('DOMContentLoaded', () => {
      const hash = window.location.hash.replace('#', '');
      if (hash === 'submissions') showPage('submissions');
      else if (hash === 'cockpit') showPage('cockpit');
      else if (hash === 'report') showPage('report');
      else if (hash === 'modal') { showPage('welcome'); openDetonationModal(); }
    });
  </script>
</body>
</html>
"""

with open('/home/kripy/Projects/MalVim/experiments/anyrun_recreation/anyrun_full_clone.html', 'w') as f:
    f.write(HTML_CONTENT.strip())

print("anyrun_full_clone.html updated with 16-node process tree, dock, filter popover, 4 network tabs, and interactive modal!")
