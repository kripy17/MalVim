import React, { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { VncDeck } from './left/VncDeck';
import { CockpitTelemetryDeck } from './left/CockpitTelemetryDeck';
import { CausalityDeck, CausalityTabType } from './right/CausalityDeck';
import { DetonationFinishModal } from './topbar/DetonationFinishModal';
import { SampleVaultModal } from './vault/SampleVaultModal';
import { CyberChefDrawer } from './drawers/CyberChefDrawer';
import { PlaybackScrubber } from './playback/PlaybackScrubber';
import { ScoreProvenancePopover } from './topbar/ScoreProvenancePopover';
import { useTacticalHotkeys } from '../hooks/useTacticalHotkeys';
import { KeybindingsHelpModal } from './hotkeys/KeybindingsHelpModal';
import {
  ExportReportModal,
  MitreMatrixModal,
  IocModal,
  DownloadSampleModal,
  RestartTaskModal,
  LicenseInfoModal,
  DropPayloadModal,
} from '../components/modals';
import { ForkSessionModal } from '../components/modals/ForkSessionModal';
import { RuleSynthesisModal } from '../components/modals/RuleSynthesisModal';
import { PanelErrorBoundary } from '../components/common/PanelErrorBoundary';
import { useTelemetryContext } from '../context/TelemetryContext';
import { AlertCircle, CheckCircle, ChevronDown, Copy, Database, Radio, Shield, ShieldAlert, Skull, X, Crosshair, Zap } from 'lucide-react';
import { generateSocTicketMarkdown, defangIndicator } from '../utils/defang';
import { MitreAttackGridCard } from './middle/MitreAttackGridCard';
import { YaraGeneratorModal } from './modals/YaraGeneratorModal';
import { CyberChefQuickBakeDrawer } from './slide_over/CyberChefQuickBakeDrawer';

interface RatConfigData {
  detected: boolean;
  family?: string;
  c2_servers: string[];
  ports: number[];
  campaign_id?: string;
  version?: string;
  mutex?: string;
  encryption_key?: string;
  salt?: string;
  install_name?: string;
  raw_config: Record<string, any>;
}

interface HoneyVaultBreach {
  pid: number;
  process_name: string;
  target_file: string;
  decoy_type: string;
  decoy_name: string;
  category: string;
  mitre_technique: string;
  action: string;
  timestamp_iso: string;
  details?: Record<string, any>;
}

interface HoneyVaultSummary {
  session_id: string;
  breached: boolean;
  breach_count: number;
  breaches: HoneyVaultBreach[];
  decoys_seeded: Array<{
    type: string;
    name: string;
    category: string;
    mitre_technique: string;
    description: string;
  }>;
}

interface EvasionTrick {
  id: string;
  category: string;
  name: string;
  technique_id: string;
  countermeasure: string;
  description: string;
  status: string;
  pid: number;
  process_name: string;
  timestamp_iso: string;
  details?: Record<string, any>;
}

interface EvasionRadarSummary {
  session_id: string;
  thwarted_count: number;
  tricks: EvasionTrick[];
  catalog: Array<{
    id: string;
    name: string;
    category: string;
    technique_id: string;
    countermeasure: string;
    description: string;
  }>;
}

interface HostResourcesTelemetry {
  cpu_percent: number;
  cpu_count: number;
  ram_total_mb: number;
  ram_used_mb: number;
  ram_free_mb: number;
  ram_available_mb: number;
  ram_percent_used: number;
  ram_percent_available: number;
  active_sessions: number;
  max_concurrent_sessions: number;
  queued_sessions: number;
  min_free_buffer_mb: number;
  status: 'healthy' | 'warning' | 'critical';
}

export const AnalystCockpit: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const {
    session,
    events,
    rawEvents,
    filteredEvents,
    networkSinks,
    rawNetworkSinks,
    droppedArtifacts = [],
    processTree,
    selectedPid,
    setSelectedPid,
    selectedCategory,
    setSelectedCategory,
    searchQuery,
    setSearchQuery,
    wsConnected,
    isLiveStreaming,
    verdict,
    extendTime,
    switchToManualStop,
    terminateSession,
    panicSession,
    restartScenario,
    switchSession,
    rehydrateSession,
    loadSession,
    isFinishModalOpen,
    setIsFinishModalOpen,
    timeTravelTime,
    setTimeTravelTime,
    effectiveTime,
    keyframes,
    showDetonateModal,
    setShowDetonateModal,
    sendPayloadToCyberChef,
    showToast,
    updateSessionSample,
  } = useTelemetryContext();

  const [showVaultModal, setShowVaultModal] = useState(false);
  const [showCyberChef, setShowCyberChef] = useState(false);
  const [activeCausalityTab, setActiveCausalityTab] = useState<CausalityTabType>('dag');

  // Tactical Keybindings & Session Modals
  const [showKeybindingsHelpModal, setShowKeybindingsHelpModal] = useState(false);
  const [showConfirmTerminate, setShowConfirmTerminate] = useState(false);
  const [selectedEventIndex, setSelectedEventIndex] = useState(0);

  // Interactive Action Modals
  const [showExportModal, setShowExportModal] = useState(false);
  const [showMitreModal, setShowMitreModal] = useState(false);
  const [showIocModal, setShowIocModal] = useState(false);
  const [showDownloadModal, setShowDownloadModal] = useState(false);
  const [showRestartModal, setShowRestartModal] = useState(false);
  const [showForkModal, setShowForkModal] = useState(false);
  const [showRuleModal, setShowRuleModal] = useState(false);
  const [showYaraGeneratorModal, setShowYaraGeneratorModal] = useState(false);
  const [showQuickBakeDrawer, setShowQuickBakeDrawer] = useState(false);
  const [quickBakeInitialInput, setQuickBakeInitialInput] = useState('');
  const [isVmPaused, setIsVmPaused] = useState(false);
  const [showLicenseModal, setShowLicenseModal] = useState(false);
  const [showScoreProvenance, setShowScoreProvenance] = useState(false);
  const [showMoreActions, setShowMoreActions] = useState(false);
  const [copyToast, setCopyToast] = useState<string | null>(null);
  const [ratConfig, setRatConfig] = useState<RatConfigData | null>(null);
  const [honeyVault, setHoneyVault] = useState<HoneyVaultSummary | null>(null);
  const [evasionRadar, setEvasionRadar] = useState<EvasionRadarSummary | null>(null);
  const [showEvasionModal, setShowEvasionModal] = useState(false);
  const [showDropPayloadModal, setShowDropPayloadModal] = useState(false);
  const [dismissedHoneyVaultBanner, setDismissedHoneyVaultBanner] = useState(false);
  const [dismissedEvasionBanner, setDismissedEvasionBanner] = useState(false);
  const [showMitreGridCard, setShowMitreGridCard] = useState(false);
  const [hostResources, setHostResources] = useState<HostResourcesTelemetry | null>(null);
  const moreActionsRef = useRef<HTMLDivElement>(null);

  // Poll Host Resources & Telemetry Governor
  useEffect(() => {
    let mounted = true;
    const fetchResources = async () => {
      try {
        const res = await fetch('/api/v1/system/resources');
        if (res.ok) {
          const data = await res.json();
          if (mounted) setHostResources(data);
        }
      } catch {
        // Silently ignore background polling failure
      }
    };
    fetchResources();
    const interval = setInterval(fetchResources, 4000);
    return () => {
      mounted = false;
      clearInterval(interval);
    };
  }, []);

  // Poll Phase P4 Honey-Vault breaches & Anti-Analysis Evasion Radar findings
  useEffect(() => {
    if (!session.id || session.id === 'standby') {
      setHoneyVault(null);
      setEvasionRadar(null);
      return;
    }
    let cancelled = false;
    const fetchP4Status = () => {
      Promise.all([
        fetch(`/api/v1/sessions/${session.id}/honey_vault`).then((r) => (r.ok ? r.json() : null)),
        fetch(`/api/v1/sessions/${session.id}/evasion_radar`).then((r) => (r.ok ? r.json() : null)),
      ])
        .then(([hv, er]) => {
          if (!cancelled) {
            if (hv) setHoneyVault(hv);
            if (er) setEvasionRadar(er);
          }
        })
        .catch(() => {});
    };
    fetchP4Status();
    if (session.status === 'completed') {
      return () => {
        cancelled = true;
      };
    }
    const interval = setInterval(fetchP4Status, 3000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [session.id, session.status, events.length]);

  useEffect(() => {
    if (!session.id || session.id === 'standby') {
      setRatConfig(null);
      return;
    }
    let cancelled = false;
    const fetchRatConfig = () => {
      fetch(`/api/v1/sessions/${session.id}/rat_config`)
        .then((r) => (r.ok ? r.json() : null))
        .then((data) => {
          if (!cancelled && data && data.detected) {
            setRatConfig(data);
          }
        })
        .catch(() => {});
    };
    fetchRatConfig();
    if (session.status === 'completed') {
      return () => {
        cancelled = true;
      };
    }
    const interval = setInterval(fetchRatConfig, 5000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [session.id, session.status]);

  // Auto-trigger Detonation Finish Wrap-Up Modal once on completion
  const hasAutoOpenedFinishModalRef = useRef<string | null>(null);
  useEffect(() => {
    if (
      session.id &&
      session.id !== 'standby' &&
      session.status === 'completed' &&
      hasAutoOpenedFinishModalRef.current !== session.id
    ) {
      hasAutoOpenedFinishModalRef.current = session.id;
      setIsFinishModalOpen(true);
    }
  }, [session.id, session.status, setIsFinishModalOpen]);

  const handleCopyRatConfigJson = () => {
    if (!ratConfig) return;
    navigator.clipboard.writeText(JSON.stringify(ratConfig, null, 2));
    setCopyToast('📋 Copied Complete RAT Config JSON');
    setTimeout(() => setCopyToast(null), 2500);
  };

  const handleCopyDefanged = (c2: string) => {
    const defanged = defangIndicator(c2);
    navigator.clipboard.writeText(defanged);
    setCopyToast(`📋 Copied defanged C2: ${defanged}`);
    setTimeout(() => setCopyToast(null), 2500);
  };

  useEffect(() => {
    if (!showMoreActions) return;
    const handleClickOutside = (e: MouseEvent) => {
      if (moreActionsRef.current && !moreActionsRef.current.contains(e.target as Node)) {
        setShowMoreActions(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, [showMoreActions]);

  // Draggable Splitter State (30% to 70% bounds, persisted to localStorage, default 55% matching blueprint)
  const [leftWidthPct, setLeftWidthPct] = useState<number>(() => {
    try {
      const saved = localStorage.getItem('malvim_deck_split_pct');
      if (saved) {
        const parsed = parseFloat(saved);
        if (!isNaN(parsed) && parsed >= 30 && parsed <= 70) {
          return parsed;
        }
      }
    } catch {
      // fallback to default
    }
    return 55;
  });

  // In-Deck Layout Switcher State ('split' | 'max_vm' | 'max_data')
  const [layoutMode, setLayoutMode] = useState<'split' | 'max_vm' | 'max_data'>('split');
  const [showMaxVmNetStrip, setShowMaxVmNetStrip] = useState<boolean>(false);
  const isDetachedScreen = searchParams.get('detached') === 'screen';

  // Vertical Left-Deck Splitter State (35% to 80% bounds, default 58% VNC / 42% Telemetry)
  const [topLeftHeightPct, setTopLeftHeightPct] = useState<number>(() => {
    try {
      const saved = localStorage.getItem('malvim_left_vert_split_pct');
      if (saved) {
        const parsed = parseFloat(saved);
        if (!isNaN(parsed) && parsed >= 35 && parsed <= 80) {
          return parsed;
        }
      }
    } catch {
      // fallback
    }
    return 58;
  });
  const [isVerticalDragging, setIsVerticalDragging] = useState<boolean>(false);
  const leftColumnRef = useRef<HTMLDivElement | null>(null);
  const vertRafIdRef = useRef<number | null>(null);

  const handleVertMouseDown = useCallback((e: React.MouseEvent) => {
    e.preventDefault();
    setIsVerticalDragging(true);
  }, []);

  const handleVertDoubleClick = useCallback(() => {
    setTopLeftHeightPct(58);
    try {
      localStorage.setItem('malvim_left_vert_split_pct', '58');
    } catch {
      // fallback
    }
  }, []);

  useEffect(() => {
    if (!isVerticalDragging) return;
    const handleVertMove = (e: MouseEvent) => {
      if (vertRafIdRef.current !== null) cancelAnimationFrame(vertRafIdRef.current);
      vertRafIdRef.current = requestAnimationFrame(() => {
        if (!leftColumnRef.current) return;
        const rect = leftColumnRef.current.getBoundingClientRect();
        if (rect.height <= 0) return;
        const rawPct = ((e.clientY - rect.top) / rect.height) * 100;
        const clamped = Math.min(80, Math.max(35, rawPct));
        setTopLeftHeightPct(clamped);
      });
    };
    const handleVertUp = () => {
      if (vertRafIdRef.current !== null) {
        cancelAnimationFrame(vertRafIdRef.current);
        vertRafIdRef.current = null;
      }
      setIsVerticalDragging(false);
      setTopLeftHeightPct((latest) => {
        try {
          localStorage.setItem('malvim_left_vert_split_pct', latest.toFixed(1));
        } catch {
          // ignore
        }
        return latest;
      });
    };
    window.addEventListener('mousemove', handleVertMove, { passive: true });
    window.addEventListener('mouseup', handleVertUp);
    return () => {
      if (vertRafIdRef.current !== null) cancelAnimationFrame(vertRafIdRef.current);
      window.removeEventListener('mousemove', handleVertMove);
      window.removeEventListener('mouseup', handleVertUp);
    };
  }, [isVerticalDragging]);

  // BroadcastChannel for cross-window multi-monitor synchronization (<5ms sync)
  const cockpitChannelRef = useRef<BroadcastChannel | null>(null);
  useEffect(() => {
    let sessionChannel: BroadcastChannel | null = null;
    let cockpitChannel: BroadcastChannel | null = null;
    try {
      sessionChannel = new BroadcastChannel('openware_session_sync');
      sessionChannel.onmessage = (event) => {
        if (event.data?.type === 'SESSION_SWITCH' && event.data.sessionId) {
          if (event.data.sessionId !== session.id) {
            loadSession(event.data.sessionId);
          }
        }
      };

      cockpitChannel = new BroadcastChannel(`openware_cockpit_${session.id}`);
      cockpitChannelRef.current = cockpitChannel;
      cockpitChannel.onmessage = (event) => {
        const msg = event.data || {};
        if (msg.type === 'vm-paused') {
          setIsVmPaused(Boolean(msg.paused));
        } else if (msg.type === 'layout-return') {
          setLayoutMode('split');
        } else if (msg.type === 'session-terminated') {
          if (isDetachedScreen) {
            showToast?.('Session terminated in primary cockpit');
          }
        }
      };
    } catch {
      // BroadcastChannel unsupported fallback
    }
    return () => {
      sessionChannel?.close();
      cockpitChannel?.close();
      cockpitChannelRef.current = null;
    };
  }, [session.id, loadSession, isDetachedScreen, showToast]);

  const handlePausedChangeWithSync = useCallback(
    (paused: boolean) => {
      setIsVmPaused(paused);
      try {
        cockpitChannelRef.current?.postMessage({ type: 'vm-paused', paused });
      } catch {
        // ignore
      }
    },
    []
  );

  const handleTerminateWithSync = useCallback(() => {
    try {
      cockpitChannelRef.current?.postMessage({ type: 'session-terminated' });
    } catch {
      // ignore
    }
    terminateSession();
  }, [terminateSession]);

  const handlePanicWithSync = useCallback(() => {
    try {
      cockpitChannelRef.current?.postMessage({ type: 'session-terminated' });
    } catch {
      // ignore
    }
    panicSession();
  }, [panicSession]);

  const handlePopOutScreen = () => {
    const url = `/sandbox?session=${session.id}&detached=screen`;
    window.open(url, `malvim_screen_${session.id}`, 'width=1280,height=800,menubar=no,toolbar=no,location=no');
  };

  useEffect(() => {
    const querySessionId = searchParams.get('session');
    if (querySessionId && querySessionId !== 'standby' && querySessionId !== session.id) {
      loadSession(querySessionId);
    }
  }, [searchParams, session.id, loadSession]);

  useEffect(() => {
    setIsVmPaused(false);
  }, [session.id]);

  const threatTags = useMemo(() => {
    if (session.id === 'standby') {
      return [];
    }
    if (verdict?.detectedSignatures && verdict.detectedSignatures.length > 0) {
      return verdict.detectedSignatures.slice(0, 6);
    }
    if (verdict?.mitreTechniques && verdict.mitreTechniques.length > 0) {
      return verdict.mitreTechniques.map((m) => m.id).slice(0, 6);
    }
    return [];
  }, [session.id, verdict]);

  const selectedProcessName = useMemo(() => {
    if (selectedPid === null) return null;
    const findInTree = (nodes: any[]): string | null => {
      for (const n of nodes) {
        if (n.pid === selectedPid) return n.comm || n.cmdline || `PID ${n.pid}`;
        if (n.children && n.children.length > 0) {
          const res = findInTree(n.children);
          if (res) return res;
        }
      }
      return null;
    };
    const nameFromTree = findInTree(processTree || []);
    if (nameFromTree) return nameFromTree;
    const ev = (events || []).find((e) => e.actor?.pid === selectedPid);
    return ev?.actor?.exe || ev?.actor?.cmdline || `PID ${selectedPid}`;
  }, [selectedPid, processTree, events]);

  const activityBars = useMemo(() => {
    const numBars = 6;
    if (session.id === 'standby' || events.length === 0) {
      return Array.from({ length: numBars }, () => ({ heightClass: 'h-1', colorClass: 'bg-slate-600/60' }));
    }
    const maxSec = Math.max(effectiveTime, ...events.map((e) => e.relative_sec || 0), 1);
    const buckets = Array.from({ length: numBars }, () => ({ count: 0, mal: 0, susp: 0 }));
    for (const ev of events) {
      const idx = Math.min(numBars - 1, Math.max(0, Math.floor(((ev.relative_sec || 0) / maxSec) * numBars)));
      buckets[idx].count += 1;
      if (ev.severity === 'malicious') buckets[idx].mal += 1;
      else if (ev.severity === 'suspicious') buckets[idx].susp += 1;
    }
    const maxBucket = Math.max(1, ...buckets.map((b) => b.count));
    return buckets.map((b) => {
      if (b.count === 0) return { heightClass: 'h-1', colorClass: 'bg-slate-600/70' };
      const ratio = b.count / maxBucket;
      const heightClass = ratio >= 0.8 ? 'h-3.5' : ratio >= 0.6 ? 'h-3' : ratio >= 0.35 ? 'h-2.5' : 'h-1.5';
      const colorClass = b.mal > 0 ? 'bg-rose-500' : b.susp > 0 ? 'bg-amber-400' : 'bg-cyan-400';
      return { heightClass, colorClass };
    });
  }, [session.id, events, effectiveTime]);

  const osMeta = useMemo(() => {
    if (session.id === 'standby') {
      return { kind: 'standby' as const, label: 'Standby' };
    }
    const raw = (session.osProfile || '').toLowerCase();
    if (raw.includes('ubuntu')) return { kind: 'ubuntu' as const, label: 'Ubuntu 24.04' };
    if (raw.includes('alpine') || raw.includes('linux')) return { kind: 'alpine' as const, label: 'Alpine Linux' };
    return { kind: 'windows' as const, label: 'Win10 64bit' };
  }, [session.id, session.osProfile]);

  const handleCopySocTicket = useCallback(() => {
    const c2Endpoints = networkSinks
      .filter((s) => s.type !== 'dns')
      .map((s) => s.sni || s.request)
      .filter(Boolean);
    const dnsQueries = networkSinks
      .filter((s) => s.type === 'dns')
      .map((s) => s.request)
      .filter(Boolean);
    const mitreTechniques = (verdict?.mitreTechniques || []).map((m: any) =>
      typeof m === 'string' ? m : `${m.id}: ${m.name || ''}`
    );
    const droppedFiles = droppedArtifacts.map((a: any) =>
      typeof a === 'string' ? a : a.name || a.path || ''
    );

    const ticketMd = generateSocTicketMarkdown({
      sessionId: session.id,
      target: session.sample?.name || 'sample.bin',
      profile: osMeta.label,
      verdict: verdict?.verdict,
      threatScore: verdict?.score,
      sha256: session.sample?.sha256,
      md5: session.sample?.md5,
      c2Endpoints,
      dnsQueries,
      mitreTechniques,
      droppedFiles,
    });

    try {
      navigator.clipboard.writeText(ticketMd);
      setCopyToast('📋 SOC Incident Ticket copied to clipboard (defanged)!');
      setTimeout(() => setCopyToast(null), 3000);
    } catch {
      setCopyToast('Failed to copy to clipboard');
      setTimeout(() => setCopyToast(null), 3000);
    }
  }, [networkSinks, verdict, droppedArtifacts, session, osMeta.label]);
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const rafIdRef = useRef<number | null>(null);

  const handleMouseDown = useCallback((e: React.MouseEvent) => {
    e.preventDefault();
    setIsDragging(true);
  }, []);

  const handleDoubleClickSplitter = useCallback(() => {
    setLeftWidthPct(55);
    try {
      localStorage.setItem('malvim_deck_split_pct', '55');
    } catch {
      // fallback
    }
  }, []);

  useEffect(() => {
    if (!isDragging) return;

    const handleMouseMove = (e: MouseEvent) => {
      if (rafIdRef.current !== null) {
        cancelAnimationFrame(rafIdRef.current);
      }
      rafIdRef.current = requestAnimationFrame(() => {
        if (!containerRef.current) return;
        const rect = containerRef.current.getBoundingClientRect();
        const rawPct = ((e.clientX - rect.left) / rect.width) * 100;
        const clamped = Math.min(70, Math.max(30, rawPct));
        setLeftWidthPct(clamped);
      });
    };

    const handleMouseUp = () => {
      if (rafIdRef.current !== null) {
        cancelAnimationFrame(rafIdRef.current);
        rafIdRef.current = null;
      }
      setIsDragging(false);
      setLeftWidthPct((latest) => {
        try {
          localStorage.setItem('malvim_deck_split_pct', latest.toFixed(1));
        } catch {
          // ignore
        }
        return latest;
      });
    };

    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    window.addEventListener('mouseup', handleMouseUp);

    return () => {
      if (rafIdRef.current !== null) {
        cancelAnimationFrame(rafIdRef.current);
      }
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('mouseup', handleMouseUp);
    };
  }, [isDragging]);

  // Global hotkeys listener
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.isContentEditable)
      ) {
        return;
      }

      // Emergency Panic Kill: Ctrl+Shift+K or Cmd+Shift+K
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && (e.key === 'K' || e.key === 'k')) {
        e.preventDefault();
        panicSession();
        return;
      }

      // CyberChef Drawer: Ctrl+Shift+C or Cmd+Shift+C
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && (e.key === 'C' || e.key === 'c')) {
        e.preventDefault();
        setShowCyberChef((prev) => !prev);
        return;
      }

      // Detonation modal: Ctrl+U or Cmd+U
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && (e.key === 'u' || e.key === 'U')) {
        e.preventDefault();
        setShowDetonateModal((prev) => !prev);
        return;
      }

      // Vault modal: Ctrl+B or Ctrl+V or Cmd+B
      if ((e.ctrlKey || e.metaKey) && (e.key === 'b' || e.key === 'v')) {
        e.preventDefault();
        setShowVaultModal((prev) => !prev);
        return;
      }

      // Escape: dismiss modals or clear selected PID
      if (e.key === 'Escape') {
        if (showKeybindingsHelpModal) {
          setShowKeybindingsHelpModal(false);
          return;
        }
        if (showConfirmTerminate) {
          setShowConfirmTerminate(false);
          return;
        }
        if (showCyberChef) {
          setShowCyberChef(false);
          return;
        }
        if (showDetonateModal) {
          setShowDetonateModal(false);
          return;
        }
        if (showVaultModal) {
          setShowVaultModal(false);
          return;
        }
        if (isFinishModalOpen) {
          setIsFinishModalOpen(false);
          return;
        }
        if (selectedPid !== null) {
          setSelectedPid(null);
          return;
        }
      }

      // Causality Tab shortcuts: 4-0 (1-3 are reserved for layout modes)
      if (!e.ctrlKey && !e.metaKey && !e.altKey && !e.shiftKey) {
        if (e.key === '4') {
          setActiveCausalityTab('registry');
        } else if (e.key === '5') {
          setActiveCausalityTab('iocs');
        } else if (e.key === '6') {
          setActiveCausalityTab('attack');
        } else if (e.key === '7') {
          setActiveCausalityTab('c2');
        } else if (e.key === '8') {
          setActiveCausalityTab('sql');
        } else if (e.key === '9') {
          setActiveCausalityTab('memory');
        } else if (e.key === '0') {
          setActiveCausalityTab('graph');
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [
    showKeybindingsHelpModal,
    showConfirmTerminate,
    showDetonateModal,
    showVaultModal,
    showCyberChef,
    isFinishModalOpen,
    selectedPid,
  ]);

  const handleTogglePause = useCallback(async () => {
    if (!session?.id || session.id === 'standby') return;
    const nextPaused = !isVmPaused;
    try {
      const res = await fetch(`/api/v1/sessions/${session.id}/control`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: nextPaused ? 'pause' : 'resume' }),
      });
      if (res.ok) {
        const data = await res.json().catch(() => ({}));
        const confirmed = Boolean(data?.is_paused ?? nextPaused);
        handlePausedChangeWithSync(confirmed);
        if (showToast) {
          showToast(confirmed ? 'VM execution paused (QMP stop)' : 'VM execution resumed (QMP cont)');
        }
      }
    } catch (err: any) {
      if (showToast) showToast(err?.message || 'Failed to toggle VM pause state');
    }
  }, [session?.id, isVmPaused, showToast]);

  const handleSendToCyberChefHotkey = useCallback(() => {
    if (events && events.length > 0) {
      const idx = Math.min(Math.max(selectedEventIndex, 0), events.length - 1);
      const ev = events[idx];
      const payload = ev
        ? ev.target?.path || ev.target?.domain || ev.target?.addr || JSON.stringify(ev, null, 2)
        : '';
      if (sendPayloadToCyberChef) {
        sendPayloadToCyberChef(payload);
      }
      if (showToast) {
        showToast(`⚡ Piped event #${ev?.seq || idx + 1} to CyberChef`);
      }
      navigate('/cyberchef?recipe=Strings');
    } else {
      navigate('/cyberchef');
    }
  }, [events, selectedEventIndex, sendPayloadToCyberChef, showToast, navigate]);

  // Tactical Vim Keybindings Hook
  useTacticalHotkeys({
    onSetLayout: (mode) => setLayoutMode(mode),
    onTogglePause: handleTogglePause,
    onOpenTerminateModal: () => setShowConfirmTerminate(true),
    onSendToCyberChef: handleSendToCyberChefHotkey,
    onNextEvent: () => {
      if (events && events.length > 0) {
        setSelectedEventIndex((prev) => Math.min(prev + 1, events.length - 1));
      }
    },
    onPrevEvent: () => {
      if (events && events.length > 0) {
        setSelectedEventIndex((prev) => Math.max(prev - 1, 0));
      }
    },
    onToggleHelpModal: () => setShowKeybindingsHelpModal((prev) => !prev),
    enabled: !isDetachedScreen,
  });

  const iocCount = useMemo(() => {
    const netCount = networkSinks.length;
    const fileCount = events.filter(
      (e) => e.category === 'file' && (e.action === 'write' || e.action === 'create')
    ).length;
    return netCount + fileCount + droppedArtifacts.length;
  }, [networkSinks, events, droppedArtifacts]);

  // High-Priority Threat Alert Banner Determinations
  const hasCanaryTouch = useMemo(() => {
    return events.some((e) => {
      const targetPath = (e.target?.path || '').replace(/\\/g, '/').toLowerCase();
      const isSyntheticStaging =
        targetPath.startsWith('/tmp/chromium_profile') ||
        targetPath.startsWith('/tmp/.chromium') ||
        targetPath.startsWith('/tmp/web_detonation') ||
        targetPath.startsWith('/tmp/chr_prof') ||
        targetPath.includes('/chromium_profile/');
      if (isSyntheticStaging) return false;
      return (
        Boolean(e.tags?.some((t) => t.toLowerCase().includes('honey') || t.toLowerCase().includes('decoy'))) ||
        targetPath.includes('.aws') ||
        targetPath.includes('login data') ||
        targetPath.includes('wallet.dat') ||
        targetPath.includes('passwords.kdbx')
      );
    });
  }, [events]);

  const activeBreach = honeyVault?.breaches?.[0];
  const activeBreachTarget = activeBreach?.target_file || activeBreach?.decoy_name || '.aws/credentials';
  const activeBreachTechnique = activeBreach?.mitre_technique || 'T1552';
  const showHoneyVaultBanner = Boolean(
    ((honeyVault?.breached || (honeyVault?.breaches && honeyVault.breaches.length > 0)) || hasCanaryTouch) &&
    !dismissedHoneyVaultBanner
  );

  const evasionThwartedCount = evasionRadar?.thwarted_count || (evasionRadar?.tricks?.length || 0);
  const activeEvasionDetails = evasionRadar?.tricks?.[0]?.name || 'RDTSC Timing / Debugger Check / Synthetic Mouse Jitter';
  const showEvasionBanner = Boolean(
    evasionThwartedCount > 0 && !dismissedEvasionBanner
  );

  // Detached Multi-Monitor Display Handler
  if (isDetachedScreen) {
    return (
      <div className="flex flex-col h-screen w-screen min-w-0 overflow-hidden bg-[#000000] text-slate-200 font-sans select-none">
        <div className="h-8 min-h-[32px] max-h-8 bg-[#000000] border-b border-[#143554] px-3 flex items-center justify-between text-xs font-mono text-slate-300 shrink-0">
          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
            <strong className="text-white text-xs tracking-wide">OPENWARE DETACHED VM DISPLAY</strong>
            <span className="text-slate-600">·</span>
            <span className="text-cyan-400 font-mono text-[11px]">{session.id}</span>
          </div>
          <div className="flex items-center gap-2 text-[10px] text-slate-400 font-mono">
            <span className="px-1.5 py-0.5 rounded bg-cyan-950/60 border border-cyan-500/40 text-cyan-300">
              ⚡ BroadcastChannel Synced
            </span>
            <button
              type="button"
              id="btn-detached-return-split"
              onClick={() => {
                try {
                  cockpitChannelRef.current?.postMessage({ type: 'layout-return' });
                } catch {
                  // ignore
                }
                window.opener?.focus?.();
                window.close();
              }}
              className="px-2 py-0.5 rounded bg-[#0a1320] hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-200 font-mono text-[10px] font-bold cursor-pointer transition-colors"
              title="Notify primary cockpit to return to Split mode and focus primary window"
            >
              ↩ Return to Split
            </button>
          </div>
        </div>
        <div className="flex-1 min-h-0 relative bg-[#030712]">
          <PanelErrorBoundary name="VNC Display">
            <VncDeck
              vncUrl={session.vncUrl}
              isAirGapped={session.isAirGapped}
              networkMode={session.networkMode}
              timeRemainingSec={session.timeRemainingSec}
              onExtendTime={(sec) => extendTime(sec || 120)}
              onPanic={handlePanicWithSync}
              onTerminate={handleTerminateWithSync}
              onSwitchToManualStop={switchToManualStop}
              isManualStop={Boolean(session.isManualStop || (session.timeRemainingSec <= 0 && session.id !== 'standby'))}
              onFastForward={() => {
                if (session.id && session.id !== 'standby') {
                  fetch(`/api/v1/sessions/${session.id}/control`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ action: 'fast_forward', seconds: 60 }),
                  }).catch(() => {});
                }
                extendTime();
              }}
              sessionId={session.id}
              connectionMode={isLiveStreaming ? 'live_ws' : 'demo'}
              timeTravelTime={timeTravelTime}
              keyframes={keyframes}
              onReturnToLive={() => setTimeTravelTime(null)}
              osProfile={session.osProfile}
              isPaused={isVmPaused}
              onPausedChange={handlePausedChangeWithSync}
            />
          </PanelErrorBoundary>
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-col h-full w-full min-w-0 overflow-hidden bg-[#060b13] text-slate-200 font-sans select-none">
      {/* Invisible Full-Screen Drag Shield Overlay to prevent iframe/canvas pointer swallow */}
      {isDragging && (
        <div
          className="fixed inset-0 z-50 cursor-col-resize select-none pointer-events-auto bg-transparent"
          aria-hidden="true"
        />
      )}

      {/* Honey-Vault Critical Breach Alert Banner */}
      {showHoneyVaultBanner && (
        <div
          id="banner-honey-vault-alert"
          className="w-full bg-rose-950/95 border-b border-rose-500/80 px-4 py-2 flex items-center justify-between text-xs font-mono text-rose-100 shadow-[0_0_20px_rgba(244,63,94,0.35)] shrink-0 z-30 animate-pulse"
        >
          <div className="flex items-center gap-2.5 flex-wrap">
            <div className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-rose-900 border border-rose-500 text-rose-200 font-bold text-[11px]">
              <Skull className="w-4 h-4 text-rose-300" />
              <span>🚨 HONEY-VAULT TRAP TRIGGERED</span>
            </div>
            <span className="font-sans font-medium text-white">
              Sample accessed decoy credentials: <strong className="text-rose-300 underline font-mono">{activeBreachTarget}</strong> ({activeBreachTechnique})!
            </span>
            <span className="px-1.5 py-0.5 rounded bg-rose-900/60 border border-rose-500/40 text-rose-200 text-[10px] font-bold">
              Verdict: 100/100 MALICIOUS
            </span>
            <span className="px-1.5 py-0.5 rounded bg-black/60 border border-rose-500/40 text-emerald-400 text-[10px] font-bold">
              ZERO FALSE POSITIVE
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              id="btn-honey-vault-view-evidence"
              onClick={() => {
                setActiveCausalityTab('events');
                setSearchQuery(activeBreachTarget);
              }}
              className="px-2.5 py-1 rounded bg-rose-600 hover:bg-rose-500 text-white font-bold text-[11px] cursor-pointer transition-colors shadow flex items-center gap-1"
            >
              <span>🔍 View Evidence</span>
            </button>
            <button
              type="button"
              onClick={() => setDismissedHoneyVaultBanner(true)}
              className="p-1 text-rose-400 hover:text-white rounded hover:bg-rose-900/50 cursor-pointer"
              title="Dismiss alert"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Anti-Analysis Evasion Thwarted Alert Banner */}
      {showEvasionBanner && (
        <div
          id="banner-evasion-thwarted-alert"
          className="w-full bg-amber-950/95 border-b border-amber-500/80 px-4 py-2 flex items-center justify-between text-xs font-mono text-amber-100 shadow-[0_0_20px_rgba(245,158,11,0.3)] shrink-0 z-30"
        >
          <div className="flex items-center gap-2.5 flex-wrap">
            <div className="flex items-center gap-1.5 px-2 py-0.5 rounded bg-amber-900 border border-amber-500 text-amber-200 font-bold text-[11px]">
              <ShieldAlert className="w-4 h-4 text-amber-300" />
              <span>🛡️ ANTI-ANALYSIS DEFENSE</span>
            </div>
            <span className="font-sans font-medium text-white">
              Hypervisor bypassed {evasionThwartedCount} evasion trick{evasionThwartedCount > 1 ? 's' : ''}: <strong className="text-amber-300 font-mono">{activeEvasionDetails}</strong>
            </span>
            <span className="px-1.5 py-0.5 rounded bg-amber-900/60 border border-amber-500/40 text-amber-200 text-[10px] font-bold">
              HYPERVISOR CLOAKED
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              id="btn-evasion-view-radar"
              onClick={() => setShowEvasionModal(true)}
              className="px-2.5 py-1 rounded bg-amber-600 hover:bg-amber-500 text-black font-bold text-[11px] cursor-pointer transition-colors shadow flex items-center gap-1"
            >
              <span>🛡️ View Evasion Radar</span>
            </button>
            <button
              type="button"
              onClick={() => setDismissedEvasionBanner(true)}
              className="p-1 text-amber-400 hover:text-white rounded hover:bg-amber-900/50 cursor-pointer"
              title="Dismiss alert"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Main Dual-Deck Operational Cockpit with Draggable Resizable Splitter */}
      <main
        ref={containerRef}
        className={`flex-1 flex flex-col md:flex-row min-h-0 min-w-0 overflow-hidden bg-[#000000] ${
          isDragging ? 'select-none cursor-col-resize' : isVerticalDragging ? 'select-none cursor-row-resize' : ''
        }`}
      >
        {/* Left Deck: In Split = VNC + Vertical Splitter + Telemetry; In Max VM = Dock Bar + Full VNC; In Data = Full-Height Companion Telemetry */}
        <div
          ref={leftColumnRef}
          style={
            layoutMode === 'split' || layoutMode === 'max_data'
              ? { width: `${layoutMode === 'max_data' ? Math.min(48, Math.max(32, leftWidthPct)) : leftWidthPct}%` }
              : undefined
          }
          className={`${
            layoutMode === 'max_vm'
              ? 'w-full !w-full flex-1 h-full min-h-0 min-w-0 flex flex-col bg-black overflow-hidden relative'
              : 'h-full min-h-0 min-w-0 flex flex-col border-r border-[#1a3654] bg-black max-md:!w-full overflow-hidden relative'
          } ${isDragging || isVerticalDragging ? 'select-none' : ''}`}
        >
          {/* Dedicated Slim Top Dock Bar in Max VM Mode (Zero Overlay Collision with VNC Controls) */}
          {layoutMode === 'max_vm' && (
            <div
              id="max-vm-dock-bar"
              className="h-8 min-h-[32px] max-h-8 bg-[#000000] border-b border-[#143554] px-3 flex items-center justify-between gap-2 font-mono text-[10px] shrink-0 z-30"
            >
              <div className="flex items-center gap-2 flex-1 min-w-0 overflow-hidden">
                <span className="text-cyan-300 font-bold flex items-center gap-1 whitespace-nowrap">
                  🖥️ MAX VM VIEW
                </span>
                <span className="text-slate-600 hidden sm:inline">·</span>
                <span className="text-slate-300 truncate max-w-[220px] hidden sm:inline" title={session.sample?.name || osMeta.label}>
                  {session.sample?.name || osMeta.label}
                </span>
                <button
                  type="button"
                  id="btn-max-vm-net-strip"
                  onClick={() => setShowMaxVmNetStrip((v) => !v)}
                  className={`px-2 py-0.5 rounded border text-[9.5px] font-bold transition-colors cursor-pointer whitespace-nowrap ${
                    showMaxVmNetStrip
                      ? 'bg-cyan-500/20 border-cyan-400 text-cyan-200'
                      : 'bg-[#0a1320] hover:bg-[#13263d] border-[#1c3d5e] text-slate-300'
                  }`}
                  title="Toggle compact bottom network telemetry strip while keeping Max VM focus"
                >
                  {showMaxVmNetStrip ? '✕ Hide Network Strip' : '🌐 Show Network Strip'}
                </button>
              </div>
              <div className="flex items-center gap-1 shrink-0">
                <button
                  type="button"
                  id="btn-max-vm-restore-split"
                  onClick={() => setLayoutMode('split')}
                  className="px-2 py-0.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-colors shadow cursor-pointer whitespace-nowrap"
                  title="Restore Split Layout [1]"
                >
                  ⊞ Split <span className="opacity-75 text-[8.5px]">1</span>
                </button>
                <button
                  type="button"
                  id="btn-max-vm-to-data"
                  onClick={() => setLayoutMode('max_data')}
                  className="px-2 py-0.5 rounded bg-[#0a1320] hover:bg-[#13263d] border border-[#1c3d5e] text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
                  title="Switch to 2-Column Data View [3]"
                >
                  📊 Data <span className="opacity-75 text-[8.5px]">3</span>
                </button>
                <button
                  type="button"
                  onClick={handlePopOutScreen}
                  className="px-2 py-0.5 rounded bg-[#0a1320] hover:bg-[#13263d] border border-[#1c3d5e] text-slate-200 hover:text-cyan-300 transition-colors cursor-pointer whitespace-nowrap"
                  title="Pop-out screen"
                >
                  🪟 Pop-Out
                </button>
              </div>
            </div>
          )}

          {/* Top: VM Live Screen Display (kept mounted & hidden in Data mode so VNC WS stays warm) */}
          <div
            style={layoutMode === 'split' ? { height: `${topLeftHeightPct}%` } : undefined}
            className={`${
              layoutMode === 'max_vm'
                ? 'flex-1 min-h-0'
                : layoutMode === 'max_data'
                ? 'hidden'
                : 'min-h-0 shrink-0'
            } flex flex-col overflow-hidden relative ${isDragging || isVerticalDragging ? 'pointer-events-none' : ''}`}
          >
            <PanelErrorBoundary name="VNC Display">
              <VncDeck
                vncUrl={session.vncUrl}
                isAirGapped={session.isAirGapped}
                networkMode={session.networkMode}
                timeRemainingSec={session.timeRemainingSec}
                onExtendTime={(sec) => extendTime(sec || 120)}
                onPanic={handlePanicWithSync}
                onTerminate={handleTerminateWithSync}
                onSwitchToManualStop={switchToManualStop}
                isManualStop={Boolean(session.isManualStop || (session.timeRemainingSec <= 0 && session.id !== 'standby'))}
                onFastForward={() => {
                  if (session.id && session.id !== 'standby') {
                    fetch(`/api/v1/sessions/${session.id}/control`, {
                      method: 'POST',
                      headers: { 'Content-Type': 'application/json' },
                      body: JSON.stringify({ action: 'fast_forward', seconds: 60 }),
                    }).catch(() => {});
                  }
                  extendTime();
                }}
                sessionId={session.id}
                connectionMode={isLiveStreaming ? 'live_ws' : 'demo'}
                timeTravelTime={timeTravelTime}
                keyframes={keyframes}
                onReturnToLive={() => setTimeTravelTime(null)}
                osProfile={session.osProfile}
                isPaused={isVmPaused}
                onPausedChange={handlePausedChangeWithSync}
              />
            </PanelErrorBoundary>
          </div>

          {/* Scrubber Bar (hidden in Data mode) */}
          {layoutMode !== 'max_data' && (
            <PanelErrorBoundary name="Timeline Scrubber">
              <PlaybackScrubber
                currentTime={effectiveTime}
                totalDuration={session.durationSec}
                isLive={timeTravelTime === null}
                sessionMode={session.id === 'standby' ? 'standby' : isLiveStreaming ? 'live' : 'replay'}
                onSeek={(t) => setTimeTravelTime(t)}
                onToggleLive={() => setTimeTravelTime(timeTravelTime === null ? effectiveTime : null)}
                events={rawEvents}
                networkSinks={rawNetworkSinks}
                keyframes={keyframes}
                searchQuery={searchQuery}
                isManualStop={Boolean(session.isManualStop || (session.timeRemainingSec <= 0 && session.id !== 'standby'))}
                onExtendTime={(sec) => extendTime(sec || 60)}
              />
            </PanelErrorBoundary>
          )}

          {/* Vertical Draggable Splitter (Split mode only: 35% to 80%, Double-click reset 58%) */}
          {layoutMode === 'split' && (
            <div
              role="separator"
              aria-orientation="horizontal"
              tabIndex={0}
              aria-valuenow={Math.round(topLeftHeightPct)}
              aria-valuemin={35}
              aria-valuemax={80}
              aria-label="Resize VNC and Telemetry vertical split"
              id="left-vertical-splitter"
              onMouseDown={handleVertMouseDown}
              onDoubleClick={handleVertDoubleClick}
              onKeyDown={(e) => {
                if (e.key === 'ArrowUp') {
                  e.preventDefault();
                  setTopLeftHeightPct((prev) => Math.max(35, Math.min(80, prev - 2)));
                } else if (e.key === 'ArrowDown') {
                  e.preventDefault();
                  setTopLeftHeightPct((prev) => Math.max(35, Math.min(80, prev + 2)));
                }
              }}
              className="h-2 -my-0.5 relative z-20 cursor-row-resize flex items-center justify-center group shrink-0 bg-[#040912] hover:bg-[#081726] focus:outline-none focus:ring-1 focus:ring-cyan-500"
              title="Drag to resize VM viewport vs Telemetry deck (35%–80%) • Double-click to reset (58/42) • Up/Down arrows"
            >
              <div
                className={`h-0.5 w-14 rounded-full transition-all duration-150 ${
                  isVerticalDragging
                    ? 'bg-cyan-400 h-1 shadow-[0_0_8px_rgba(6,182,212,0.6)]'
                    : 'bg-slate-700/80 group-hover:bg-cyan-400/90 group-focus:bg-cyan-400'
                }`}
              />
            </div>
          )}

          {/* Data Mode Companion Header */}
          {layoutMode === 'max_data' && (
            <div className="h-8 min-h-[32px] bg-[#000000] border-b border-[#143554] px-3 flex items-center justify-between text-[10px] font-mono shrink-0">
              <span className="text-cyan-300 font-bold flex items-center gap-1.5">
                📊 FULL INFO · NETWORK / ARTIFACTS COMPANION
              </span>
              <button
                type="button"
                id="btn-data-restore-split"
                onClick={() => setLayoutMode('split')}
                className="px-2 py-0.5 rounded bg-[#0a1320] hover:bg-[#13263d] border border-[#1c3d5e] text-slate-200 cursor-pointer"
                title="Show VM Viewport (Split Mode)"
              >
                ⊞ Show VM <span className="opacity-70 text-[8.5px]">1</span>
              </button>
            </div>
          )}

          {/* Bottom: Telemetry Deck (Split = flex-1 below splitter; Data = full-height Left column; Max VM = optional Network Strip) */}
          {(layoutMode !== 'max_vm' || showMaxVmNetStrip) && (
            <div
              className={`${
                layoutMode === 'max_vm'
                  ? 'h-44 min-h-[160px] border-t border-[#143554] shrink-0'
                  : 'flex-1 min-h-0'
              } flex flex-col overflow-hidden ${isDragging || isVerticalDragging ? 'pointer-events-none' : ''}`}
            >
              <PanelErrorBoundary name="Telemetry Deck">
                <CockpitTelemetryDeck
                  events={events}
                  networkSinks={networkSinks}
                  droppedArtifacts={droppedArtifacts}
                  session={session}
                  selectedPid={selectedPid}
                  selectedProcessName={selectedProcessName}
                  onSelectPid={setSelectedPid}
                  processTree={processTree}
                  onOpenCyberChef={(p) => {
                    sendPayloadToCyberChef(p);
                    navigate('/tools/cyberchef');
                  }}
                />
              </PanelErrorBoundary>
            </div>
          )}
        </div>

        {/* Draggable Divider Splitter Bar (30% to 70% bounds) with a11y & Keyboard Controls */}
        <div
          role="separator"
          tabIndex={0}
          aria-valuenow={Math.round(leftWidthPct)}
          aria-valuemin={30}
          aria-valuemax={70}
          aria-label="Resize dual deck layout"
          onMouseDown={handleMouseDown}
          onDoubleClick={handleDoubleClickSplitter}
          onKeyDown={(e) => {
            if (e.key === 'ArrowLeft') {
              e.preventDefault();
              setLeftWidthPct((prev) => Math.max(30, Math.min(70, prev - 2)));
            } else if (e.key === 'ArrowRight') {
              e.preventDefault();
              setLeftWidthPct((prev) => Math.max(30, Math.min(70, prev + 2)));
            }
          }}
          className={`${layoutMode === 'max_vm' ? 'hidden' : 'hidden md:flex'} w-2.5 -mx-1 relative z-20 cursor-col-resize items-center justify-center group shrink-0 transition-colors focus:outline-none focus:ring-1 focus:ring-cyan-500`}
          title="Drag to resize decks (30% - 70%) • Double-click to reset (55/45) • Arrow keys to adjust"
        >
          <div
            className={`w-1 h-12 rounded-full transition-all duration-150 ${
              isDragging
                ? 'bg-cyan-400 w-1.5 shadow-[0_0_8px_rgba(6,182,212,0.6)]'
                : 'bg-slate-700/80 group-hover:bg-cyan-400/90 group-focus:bg-cyan-400'
            }`}
          />
        </div>

        {/* Right Deck: Consolidated Sleek Analysis Header + Live Causality DAG */}
        <div
          style={
            layoutMode === 'max_vm'
              ? { display: 'none' }
              : layoutMode === 'split'
              ? { width: `${100 - leftWidthPct}%`, maxWidth: `calc(100% - ${leftWidthPct}%)` }
              : layoutMode === 'max_data'
              ? {
                  width: `${100 - Math.min(48, Math.max(32, leftWidthPct))}%`,
                  maxWidth: `calc(100% - ${Math.min(48, Math.max(32, leftWidthPct))}%)`,
                }
              : undefined
          }
          className={`cockpit-right-deck h-full min-h-0 min-w-0 flex-shrink-0 flex flex-col bg-[#030712] relative overflow-hidden ${
            layoutMode === 'max_vm' ? '!hidden' : 'max-md:!w-full'
          } ${isDragging || isVerticalDragging ? 'pointer-events-none select-none' : ''}`}
        >
          {/* Streamlined 2-Row Cockpit Header */}
          <div className="bg-[#091726] border-b border-[#1a3654] px-3 py-1.5 flex flex-col gap-1.5 text-xs flex-shrink-0 z-20">
            {/* Row 1: Identity (Sample + Verdict + Status) + Layout Switcher */}
            <div className="flex flex-wrap items-center justify-between gap-2 min-w-0">
              <div className="flex items-center gap-1.5 min-w-0">
                {/* OS Icon */}
                <div className="w-4 h-4 shrink-0 flex items-center justify-center" title={osMeta.label}>
                  {osMeta.kind === 'alpine' ? (
                    <svg className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none">
                      <polygon points="12,3 22,19 2,19" fill="#0d597f" stroke="#38bdf8" strokeWidth="1.5" />
                      <polygon points="12,3 17,12 12,10 7,12" fill="#e0f2fe" />
                    </svg>
                  ) : osMeta.kind === 'ubuntu' ? (
                    <svg className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none">
                      <circle cx="12" cy="12" r="10" fill="#e95420" />
                      <circle cx="12" cy="12" r="4" fill="#ffffff" />
                    </svg>
                  ) : osMeta.kind === 'standby' ? (
                    <svg className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="#00b4d8" strokeWidth="1.8">
                      <path d="M12 2L4 6v6c0 5.2 3.4 9.9 8 11 4.6-1.1 8-5.8 8-11V6l-8-4z" fill="rgba(0,180,216,0.12)" />
                    </svg>
                  ) : (
                    <svg className="w-3.5 h-3.5" viewBox="0 0 88 88" fill="#00a2e8">
                      <path d="M0,12.4 L35.6,7.5 L35.6,42.4 L0,42.4 Z M0,46.5 L35.6,46.5 L35.6,81.4 L0,76.5 Z M39.7,6.9 L88,0 L88,42.4 L39.7,42.4 Z M39.7,46.5 L88,46.5 L88,88 L39.7,81.1 Z" />
                    </svg>
                  )}
                </div>

                {/* Sample Name */}
                <span
                  onClick={() => setIsFinishModalOpen(true)}
                  className="font-bold text-white text-xs truncate min-w-[70px] max-w-[180px] cursor-pointer hover:text-cyan-300 transition-colors"
                  title={`${session.sample?.name || 'sample.bin'} (Click for Sample Details)`}
                >
                  {session.id === 'standby' ? 'Awaiting Detonation' : (session.sample?.name || 'sample.bin')}
                </span>

                {/* Fork badge and Parent return breadcrumb */}
                {(session.parent_session_id || (session as any).parentSessionId) ? (
                  <button
                    type="button"
                    id="btn-return-parent-session"
                    onClick={() => {
                      const parentId = session.parent_session_id || (session as any).parentSessionId;
                      if (parentId) {
                        switchSession(parentId);
                      }
                    }}
                    className="px-2 py-0.5 rounded bg-purple-950/90 hover:bg-purple-900 border border-purple-500/60 hover:border-purple-400 text-purple-200 font-mono text-[10px] font-bold shrink-0 flex items-center gap-1 cursor-pointer transition-colors shadow-sm"
                    title={`Forked from ${session.parent_session_id || (session as any).parentSessionId}. Click to return to parent session.`}
                  >
                    <span>🔱 Forked from:</span>
                    <span className="underline">
                      {(session.parent_session_id || (session as any).parentSessionId).slice(0, 10)}...
                    </span>
                  </button>
                ) : (session.id.includes('_fork_') || session.id.includes('_branch_')) ? (
                  <span className="px-1 py-0.2 rounded bg-purple-950/80 border border-purple-500/50 text-purple-300 font-mono text-[9px] font-semibold shrink-0">
                    🔱 Fork
                  </span>
                ) : null}

                {/* Threat Verdict Pill (Clickable for Score Provenance) */}
                <button
                  type="button"
                  onClick={() => {
                    if (session.id !== 'standby') setShowScoreProvenance((prev) => !prev);
                  }}
                  className={`flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-black uppercase tracking-wider shrink-0 cursor-pointer transition-all border whitespace-nowrap ${
                    session.id === 'standby'
                      ? 'bg-slate-800 text-slate-300 border-slate-700'
                      : verdict.score >= 60 || verdict.verdict === 'MALICIOUS'
                      ? 'bg-rose-500/20 text-rose-300 border-rose-500/50 shadow-[0_0_8px_rgba(244,63,94,0.3)] hover:bg-rose-500/30'
                      : verdict.score >= 30 || verdict.verdict === 'SUSPICIOUS'
                      ? 'bg-amber-500/20 text-amber-300 border-amber-500/50 shadow-[0_0_8px_rgba(245,158,11,0.2)] hover:bg-amber-500/30'
                      : 'bg-emerald-500/20 text-emerald-300 border-emerald-500/50 shadow-[0_0_8px_rgba(16,185,129,0.2)] hover:bg-emerald-500/30'
                  }`}
                  title={session.id !== 'standby' ? 'Click to inspect mathematical score provenance' : undefined}
                >
                  <span>{session.id === 'standby' ? '🛡️' : '☢'}</span>
                  <span>
                    {session.id === 'standby'
                      ? 'STANDBY'
                      : `${verdict.verdict || (verdict.score >= 60 ? 'MALICIOUS' : 'SUSPICIOUS')} ${verdict.score}/100`}
                  </span>
                </button>

                {/* Persistent Manual Stop Badge */}
                {(session.isManualStop || (session.timeRemainingSec <= 0 && session.id !== 'standby')) && (
                  <span
                    id="badge-cockpit-manual-stop"
                    className="px-2 py-0.5 rounded text-[10px] font-mono font-bold text-emerald-400 bg-emerald-950/40 border border-emerald-800 flex items-center gap-1 select-none animate-pulse shrink-0 whitespace-nowrap"
                    title="Manual Stop Mode: Countdown auto-termination is disabled. VM runs until manually terminated."
                  >
                    <span id="topbar-badge-manual-stop" className="flex items-center gap-1">
                      <span>♾️</span>
                      <span>MANUAL STOP</span>
                    </span>
                  </span>
                )}
              </div>

              {/* Right: Layout Switcher + ATT&CK Matrix Toggle */}
              <div className="flex items-center gap-0.5 bg-[#071524] border border-[#143554] p-0.5 rounded text-[9.5px] font-mono shrink-0">
                <button
                  type="button"
                  id="btn-layout-split"
                  onClick={() => setLayoutMode('split')}
                  className={`px-1.5 py-0.5 rounded transition-colors cursor-pointer flex items-center gap-1 whitespace-nowrap ${
                    layoutMode === 'split'
                      ? 'bg-cyan-600 text-white font-bold shadow-sm'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                  title="Split Screen (55/45 balanced view) [Shortcut: 1]"
                >
                  <span>⊞ Split</span>
                  <span className="text-[8.5px] opacity-70 bg-black/30 px-1 py-0.2 rounded font-mono">1</span>
                </button>
                <button
                  type="button"
                  id="btn-layout-max-vm"
                  onClick={() => setLayoutMode('max_vm')}
                  className={`px-1.5 py-0.5 rounded transition-colors cursor-pointer flex items-center gap-1 whitespace-nowrap ${
                    layoutMode === 'max_vm'
                      ? 'bg-cyan-600 text-white font-bold shadow-sm'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                  title="Maximize VM (100% viewport) [Shortcut: 2]"
                >
                  <span>🖥️ Max VM</span>
                  <span className="text-[8.5px] opacity-70 bg-black/30 px-1 py-0.2 rounded font-mono">2</span>
                </button>
                <button
                  type="button"
                  id="btn-layout-max-data"
                  onClick={() => setLayoutMode('max_data')}
                  className={`px-1.5 py-0.5 rounded transition-colors cursor-pointer flex items-center gap-1 whitespace-nowrap ${
                    layoutMode === 'max_data'
                      ? 'bg-cyan-600 text-white font-bold shadow-sm'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                  title="Maximize Telemetry Data (100% width) [Shortcut: 3]"
                >
                  <span>📊 Data</span>
                  <span className="text-[8.5px] opacity-70 bg-black/30 px-1 py-0.2 rounded font-mono">3</span>
                </button>
                <button
                  type="button"
                  id="btn-layout-popout"
                  onClick={handlePopOutScreen}
                  className="px-1.5 py-0.5 rounded text-slate-400 hover:text-cyan-300 transition-colors flex items-center gap-1 cursor-pointer whitespace-nowrap"
                  title="Pop-Out VM to separate secondary monitor window"
                >
                  <span>🪟 Pop-Out</span>
                </button>
                <button
                  type="button"
                  id="btn-toggle-mitre-grid"
                  onClick={() => setShowMitreGridCard((prev) => !prev)}
                  className={`px-1.5 py-0.5 rounded transition-colors cursor-pointer flex items-center gap-1 whitespace-nowrap ${
                    showMitreGridCard
                      ? 'bg-rose-950/80 text-rose-300 border border-rose-500/50 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                  title="Toggle Visual MITRE ATT&CK Matrix Grid Card [Shortcut: 6]"
                >
                  <Crosshair className="w-3 h-3 text-rose-400" />
                  <span>ATT&amp;CK</span>
                </button>
              </div>
            </div>

            {/* Row 2: Core Analyst Actions + Consolidated Actions Dropdown */}
            <div className="flex flex-wrap items-center justify-between gap-1 font-mono text-[10px] min-w-0">
              <div className="flex flex-wrap items-center gap-1 min-w-0">
                <button
                  type="button"
                  id="btn-open-yara-generator"
                  onClick={() => setShowYaraGeneratorModal(true)}
                  className="px-2 py-0.5 rounded bg-cyan-950/80 hover:bg-cyan-900 border border-cyan-500/60 text-cyan-300 font-bold transition-all cursor-pointer flex items-center gap-1 shadow-sm hover:shadow-[0_0_10px_rgba(6,182,212,0.4)] whitespace-nowrap shrink-0"
                  title="Synthesize Production-Grade YARA Rule from Forensic Artifacts"
                >
                  <Shield className="w-3 h-3 text-cyan-400" />
                  <span>YARA</span>
                </button>
                {isLiveStreaming && session.id !== 'standby' && (
                  <button
                    type="button"
                    id="btn-drop-payload-modal"
                    onClick={() => setShowDropPayloadModal(true)}
                    className="px-2 py-0.5 rounded bg-emerald-950/80 hover:bg-emerald-900 border border-emerald-500/60 text-emerald-300 font-bold transition-all cursor-pointer flex items-center gap-1 shadow-sm hover:shadow-[0_0_10px_rgba(16,185,129,0.4)] whitespace-nowrap shrink-0"
                    title="Drop & optionally detonate a payload inside the running microVM"
                  >
                    <span>📤 Drop Sample</span>
                  </button>
                )}
                <button
                  type="button"
                  id="btn-toggle-quickbake"
                  onClick={() => setShowQuickBakeDrawer((prev) => !prev)}
                  className={`px-2 py-0.5 rounded border font-mono font-bold text-[10px] flex items-center gap-1 transition-all cursor-pointer shadow-sm whitespace-nowrap shrink-0 ${
                    showQuickBakeDrawer
                      ? 'bg-emerald-950/80 border-emerald-500/80 text-emerald-300 shadow-[0_0_12px_rgba(16,185,129,0.4)]'
                      : 'bg-[#143554] hover:bg-[#1c4a75] border-[#1c4a75] text-slate-300 hover:text-white'
                  }`}
                  title="In-Cockpit CyberChef Quick-Bake Drawer (Base64, XOR, Defang, URL, Hex)"
                >
                  <Zap className="w-3 h-3 text-emerald-400" />
                  <span>Quick-Bake</span>
                </button>
                <button
                  type="button"
                  id="btn-cockpit-report"
                  onClick={() => navigate(session.id && session.id !== 'standby' ? `/report?session=${session.id}` : '/report')}
                  className="px-2 py-0.5 rounded bg-[#143554] hover:bg-[#1c4a75] border border-[#1c4a75] text-white font-bold transition-colors cursor-pointer flex items-center gap-1 whitespace-nowrap shrink-0"
                  title="Comprehensive Forensic Report"
                >
                  <span>📑 Report</span>
                </button>
                {(session.status === 'completed' || session.timeRemainingSec <= 0) && session.id !== 'standby' && (
                  <button
                    type="button"
                    id="btn-view-wrap-up"
                    onClick={() => setIsFinishModalOpen(true)}
                    className="px-2 py-0.5 rounded bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/60 text-amber-300 hover:text-amber-200 font-bold font-mono transition-all cursor-pointer flex items-center gap-1 shadow-[0_0_10px_rgba(245,158,11,0.3)] animate-pulse whitespace-nowrap shrink-0"
                    title="Detonation complete: Review forensic dossier wrap-up & triage decisions"
                  >
                    <span>🏁 Wrap-Up Dossier</span>
                  </button>
                )}
                <button
                  type="button"
                  id="btn-evasion-radar"
                  onClick={() => setShowEvasionModal(true)}
                  className={`px-2 py-0.5 rounded border font-mono font-bold text-[10px] flex items-center gap-1 transition-all cursor-pointer shadow-sm whitespace-nowrap shrink-0 ${
                    (evasionRadar?.thwarted_count || 0) > 0
                      ? 'bg-emerald-950/70 hover:bg-emerald-900 border-emerald-500/60 text-emerald-300 shadow-[0_0_12px_rgba(16,185,129,0.3)] animate-pulse'
                      : 'bg-[#143554] hover:bg-[#1c4a75] border-[#1c4a75] text-slate-300'
                  }`}
                  title="Anti-Analysis Evasion Radar Scorecard & Countermeasures"
                >
                  <span>🛡️ Evasion: {evasionRadar?.thwarted_count || 0}</span>
                </button>
              </div>

              <div className="flex items-center gap-1.5 shrink-0">
                {/* Compact Telemetry Strip (in Max Data mode) */}
                <div className={`items-center gap-2 text-[10.5px] font-mono text-slate-400 shrink-0 ${layoutMode === 'max_data' ? 'flex' : 'hidden'}`}>
                  {session.sample?.md5 && session.sample.md5 !== 'N/A' && (
                    <span className="truncate max-w-[110px]" title={`MD5: ${session.sample.md5}`}>
                      MD5: <span className="text-slate-300">{session.sample.md5.slice(0, 8)}...</span>
                    </span>
                  )}
                  <span className="text-slate-600">·</span>
                  <span><strong className="text-cyan-300">{events.length}</strong> Evs</span>
                  <span className="text-slate-600">·</span>
                  <span><strong className="text-cyan-300">{processTree.length}</strong> Procs</span>
                  <span className="text-slate-600">·</span>
                  <span className={`text-[10px] font-bold ${session.id === 'standby' ? 'text-slate-500' : 'text-emerald-400'}`}>
                    {session.id === 'standby' ? 'Idle' : 'KVM Tap'}
                  </span>
                </div>

                {/* Consolidated Actions Dropdown Menu */}
                <div className="relative" ref={moreActionsRef}>
                  <button
                    type="button"
                    id="btn-cockpit-more-actions"
                    onClick={() => setShowMoreActions((prev) => !prev)}
                    className={`flex items-center gap-1 px-2 py-0.5 rounded border font-bold transition-colors cursor-pointer whitespace-nowrap ${
                      showMoreActions
                        ? 'bg-cyan-500/20 border-cyan-400 text-cyan-200'
                        : 'bg-[#143554] hover:bg-[#1c4a75] border-cyan-500/30 text-slate-100'
                    }`}
                    title="Secondary Analyst Tools (SOC Ticket, Export, Rules, Vault, Sample, Fork, Restart)"
                  >
                    <span>Actions</span>
                    <ChevronDown className={`w-3 h-3 text-cyan-400 transition-transform ${showMoreActions ? 'rotate-180' : ''}`} />
                  </button>
                  {showMoreActions && (
                    <div
                      id="menu-cockpit-actions"
                      className="absolute right-0 top-full mt-1 w-56 bg-[#030712] border border-cyan-500/40 rounded-xl shadow-2xl shadow-black/80 py-1.5 z-50 flex flex-col font-mono text-[11px]"
                    >
                      <button
                        type="button"
                        id="btn-copy-soc-ticket"
                        onClick={() => {
                          setShowMoreActions(false);
                          handleCopySocTicket();
                        }}
                        className="px-3 py-1.5 text-left text-cyan-300 hover:bg-[#0c1f33] flex items-center gap-2 cursor-pointer"
                      >
                        <span>📋 Copy SOC Ticket</span>
                      </button>
                      <button
                        type="button"
                        id="btn-cockpit-export"
                        onClick={() => {
                          setShowMoreActions(false);
                          setShowExportModal(true);
                        }}
                        className="px-3 py-1.5 text-left text-slate-200 hover:bg-[#0c1f33] flex items-center gap-2 cursor-pointer"
                      >
                        <span>📦 Export Artifacts</span>
                      </button>
                      <button
                        type="button"
                        id="btn-cockpit-rules"
                        onClick={() => {
                          setShowMoreActions(false);
                          setShowRuleModal(true);
                        }}
                        className="px-3 py-1.5 text-left text-[#00d2ff] hover:bg-[#0c1f33] flex items-center gap-2 cursor-pointer"
                      >
                        <span>⚡ Synthesized Rules</span>
                      </button>
                      <button
                        type="button"
                        id="btn-cockpit-vault"
                        onClick={() => {
                          setShowMoreActions(false);
                          setShowVaultModal(true);
                        }}
                        className="px-3 py-1.5 text-left text-slate-200 hover:bg-[#0c1f33] flex items-center gap-2 cursor-pointer"
                      >
                        <span>🗄️ Threat Vault</span>
                      </button>
                      <button
                        type="button"
                        id="btn-cockpit-iocs"
                        onClick={() => {
                          setShowMoreActions(false);
                          setShowIocModal(true);
                        }}
                        className="px-3 py-1.5 text-left text-slate-200 hover:bg-[#0c1f33] flex items-center justify-between cursor-pointer"
                      >
                        <span>🎯 Forensic IOCs</span>
                        <span className="text-[10px] text-cyan-400 font-bold">({iocCount})</span>
                      </button>
                      <button
                        type="button"
                        id="btn-cockpit-download-sample"
                        onClick={() => {
                          setShowMoreActions(false);
                          setShowDownloadModal(true);
                        }}
                        className="px-3 py-1.5 text-left text-slate-200 hover:bg-[#0c1f33] flex items-center gap-2 cursor-pointer"
                      >
                        <span>⬇ Download Sample</span>
                      </button>
                      <button
                        type="button"
                        id="btn-fork-session"
                        onClick={() => {
                          setShowMoreActions(false);
                          setShowForkModal(true);
                        }}
                        className="px-3 py-1.5 text-left text-purple-300 hover:bg-[#0c1f33] flex items-center gap-2 cursor-pointer border-t border-slate-800/80 mt-1 pt-1.5"
                      >
                        <span>🔱 Fork VM</span>
                      </button>
                      <button
                        type="button"
                        id="btn-cockpit-restart"
                        onClick={() => {
                          setShowMoreActions(false);
                          setShowRestartModal(true);
                        }}
                        className="px-3 py-1.5 text-left text-slate-300 hover:bg-[#0c1f33] hover:text-white flex items-center gap-2 cursor-pointer"
                      >
                        <span>🔄 Restart Task</span>
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* Live Causality Deck Body */}
          <div className="flex-1 min-h-0 overflow-hidden flex flex-col relative">
            {/* Pinned Glowing RAT Config Card if extracted */}
            {ratConfig && ratConfig.detected && (
              <div
                id="rat-config-card"
                className="mx-3 mt-2 mb-1 p-2.5 rounded-lg bg-[#071322] border border-amber-500/60 shadow-[0_0_15px_rgba(245,158,11,0.25)] flex flex-col gap-2 shrink-0 z-10"
              >
                <div className="flex items-center justify-between border-b border-amber-500/30 pb-1.5 flex-wrap gap-2">
                  <div className="flex items-center gap-2">
                    <span className="w-2 h-2 rounded-full bg-amber-400 animate-ping" />
                    <span className="text-amber-400 font-bold text-xs uppercase tracking-wider flex items-center gap-1.5 font-mono">
                      <span>🎯</span>
                      <span>Automated RAT Config Extracted: {ratConfig.family}</span>
                    </span>
                    {ratConfig.version && (
                      <span className="px-1.5 py-0.2 rounded bg-amber-500/20 text-amber-300 text-[10px] font-mono border border-amber-500/40">
                        v{ratConfig.version}
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      id="btn-copy-rat-config"
                      onClick={handleCopyRatConfigJson}
                      className="px-2 py-0.5 rounded bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/50 text-amber-300 hover:text-white font-mono text-[10px] cursor-pointer transition-colors flex items-center gap-1"
                      title="Copy Complete RAT Config JSON"
                    >
                      <Copy className="w-3 h-3" />
                      <span>Copy Config JSON</span>
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-[11px] font-mono">
                  {/* C2 Servers */}
                  <div className="col-span-2 bg-[#040c17] p-1.5 rounded border border-[#143554]">
                    <span className="text-slate-400 text-[10px] block font-bold mb-0.5">C2 SERVERS (DEFANGED)</span>
                    <div className="flex flex-wrap gap-1">
                      {ratConfig.c2_servers && ratConfig.c2_servers.length > 0 ? (
                        ratConfig.c2_servers.map((c2, i) => (
                          <button
                            key={i}
                            type="button"
                            onClick={() => handleCopyDefanged(c2)}
                            className="px-1.5 py-0.5 rounded bg-rose-950/60 hover:bg-rose-900 border border-rose-700/50 text-rose-300 hover:text-white text-[10px] cursor-pointer transition-colors flex items-center gap-1"
                            title="Click to copy defanged C2 server"
                          >
                            <span>{defangIndicator(c2)}</span>
                            <Copy className="w-2.5 h-2.5 opacity-60" />
                          </button>
                        ))
                      ) : (
                        <span className="text-slate-500 text-[10px] italic">None detected</span>
                      )}
                    </div>
                  </div>

                  {/* Ports */}
                  <div className="bg-[#040c17] p-1.5 rounded border border-[#143554]">
                    <span className="text-slate-400 text-[10px] block font-bold mb-0.5">PORTS</span>
                    <span className="text-cyan-300 font-bold">{ratConfig.ports?.join(', ') || 'N/A'}</span>
                  </div>

                  {/* Campaign ID */}
                  <div className="bg-[#040c17] p-1.5 rounded border border-[#143554]">
                    <span className="text-slate-400 text-[10px] block font-bold mb-0.5">CAMPAIGN ID</span>
                    <span className="text-slate-200 truncate block" title={ratConfig.campaign_id || 'Default'}>
                      {ratConfig.campaign_id || 'Default'}
                    </span>
                  </div>

                  {/* Mutex */}
                  <div className="col-span-2 bg-[#040c17] p-1.5 rounded border border-[#143554]">
                    <span className="text-slate-400 text-[10px] block font-bold mb-0.5">MUTEX</span>
                    <span className="text-amber-300 truncate block select-all">{ratConfig.mutex || 'None'}</span>
                  </div>

                  {/* Encryption Key / Salt */}
                  <div className="col-span-2 bg-[#040c17] p-1.5 rounded border border-[#143554]">
                    <span className="text-slate-400 text-[10px] block font-bold mb-0.5">ENCRYPTION KEY / SALT</span>
                    <span className="text-emerald-300 truncate block select-all" title={ratConfig.encryption_key || ''}>
                      {ratConfig.encryption_key ? `${ratConfig.encryption_key}${ratConfig.salt ? ` (Salt: ${ratConfig.salt})` : ''}` : 'N/A'}
                    </span>
                  </div>
                </div>
              </div>
            )}

            {/* Phase P4: Honey-Vault Canary Decoy Alert */}
            {honeyVault?.breached && honeyVault.breaches.length > 0 && (
              <div
                id="honey-vault-alert"
                className="mx-3 my-2 p-3 rounded-xl bg-gradient-to-r from-rose-950/90 via-red-950/80 to-rose-950/90 border-2 border-rose-500/80 shadow-[0_0_20px_rgba(244,63,94,0.35)] animate-pulse flex flex-col gap-2 z-10 font-mono"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 rounded-full bg-rose-500 animate-ping" />
                    <span className="text-xs font-black text-rose-300 uppercase tracking-wider flex items-center gap-1.5">
                      🚨 HONEY-VAULT CANARY BREACH DETECTED (CANARY TRAP TRIPPED)
                    </span>
                  </div>
                  <span className="px-2 py-0.5 rounded-full bg-rose-500 text-black text-[10px] font-black uppercase tracking-wider shadow-sm">
                    100/100 MALICIOUS
                  </span>
                </div>

                <div className="text-xs text-rose-200 leading-relaxed">
                  Infostealer accessed decoy canary credentials:
                  <span className="font-bold text-white underline ml-1">
                    {honeyVault.breaches[0].decoy_name}
                  </span>
                  {' '}({honeyVault.breaches[0].mitre_technique})
                </div>

                <div className="p-2 rounded bg-black/60 border border-rose-500/40 text-[11px] flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-3">
                    <span className="text-slate-400">PID: <strong className="text-white">{honeyVault.breaches[0].pid}</strong></span>
                    <span className="text-slate-400">Process: <strong className="text-rose-400">{honeyVault.breaches[0].process_name}</strong></span>
                    <span className="text-slate-400">Target: <strong className="text-cyan-300 truncate max-w-[240px]" title={honeyVault.breaches[0].target_file}>{honeyVault.breaches[0].target_file}</strong></span>
                  </div>
                  <span className="px-2 py-0.5 rounded bg-rose-900/60 text-rose-200 text-[10px] uppercase font-bold border border-rose-500/30">
                    ZERO FALSE POSITIVE
                  </span>
                </div>
              </div>
            )}

            {/* Visual MITRE ATT&CK Matrix Grid Card */}
            {showMitreGridCard && (
              <div className="px-3 shrink-0">
                <MitreAttackGridCard
                  verdict={verdict}
                  events={events}
                  onSelectTechnique={(techId) => {
                    setSearchQuery(techId);
                    setActiveCausalityTab('events');
                  }}
                  selectedTechniqueId={searchQuery}
                />
              </div>
            )}

            <PanelErrorBoundary name="Causality Deck">
              <CausalityDeck
                tree={processTree}
                events={filteredEvents}
                networkSinks={networkSinks}
                verdict={verdict}
                selectedPid={selectedPid}
                onSelectPid={setSelectedPid}
                selectedProcessName={selectedProcessName}
                selectedCategory={selectedCategory}
                onSelectCategory={setSelectedCategory}
                searchQuery={searchQuery}
                onSearchChange={setSearchQuery}
                connectionMode={isLiveStreaming ? 'live_ws' : 'demo'}
                sessionId={session.id}
                osProfile={session.osProfile}
                activeTab={activeCausalityTab}
                onTabChange={setActiveCausalityTab}
                sampleName={session.sample?.name}
                onDetonateChild={(childData) => {
                  const port =
                    childData.ws_port ||
                    childData.session?.ws_port ||
                    childData.vnc_port ||
                    6080;
                  switchSession(
                    childData.session_id,
                    childData.sample_metadata || childData.sample,
                    port,
                    childData.os_profile || childData.session?.os_profile
                  );
                }}
              />
            </PanelErrorBoundary>
          </div>
        </div>
      </main>

      {/* Global Persistent Bottom Bar: OpenWare Autonomous Engine Telemetry */}
      <footer className="cockpit-bottom-bar h-7 z-35 bg-[#060b13] border-t border-[#1a3654] flex items-center justify-between px-4 text-[11px] font-mono flex-shrink-0 select-none">
        <div className="flex items-center gap-2.5 min-w-0">
          <button
            onClick={() => setShowLicenseModal(true)}
            className="cursor-pointer bg-[#00b4d8] hover:bg-[#3bc8f4] text-black font-extrabold text-[10px] px-1.5 py-0.5 rounded transition-colors shrink-0"
            title="Open Hypervisor Telemetry & License Status"
          >
            SYS
          </button>
          <span className="text-[#a4c4e0] truncate">
            {session.id === 'standby'
              ? '[KVM] Hypervisor Standby · Select Sample or Open Vault Session'
              : `[KVM] Session ${session.id} (${osMeta.label}) · Events: ${rawEvents.length} · Network Sinks: ${rawNetworkSinks.length}`}
          </span>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {hostResources && (
            <div
              className={`flex items-center gap-1.5 px-2 py-0.5 rounded border text-[10px] font-mono transition-colors ${
                hostResources.status === 'critical'
                  ? 'bg-rose-950/60 border-rose-500/50 text-rose-300'
                  : hostResources.status === 'warning'
                  ? 'bg-amber-950/60 border-amber-500/50 text-amber-300'
                  : 'bg-[#091522] border-[#183a5e] text-slate-300'
              }`}
              title={`CPU: ${hostResources.cpu_percent}% (${hostResources.cpu_count} Cores) · Free RAM: ${hostResources.ram_available_mb}MB / ${hostResources.ram_total_mb}MB · Min Buffer: ${hostResources.min_free_buffer_mb}MB`}
            >
              <span className="text-cyan-400">💻</span>
              <span>
                Host RAM:{' '}
                <strong
                  className={
                    hostResources.ram_percent_available < 15
                      ? 'text-rose-400 font-bold'
                      : hostResources.ram_percent_available < 25
                      ? 'text-amber-400 font-bold'
                      : 'text-emerald-400 font-bold'
                  }
                >
                  {hostResources.ram_percent_available}% Available
                </strong>
              </span>
              <span className="text-slate-600">|</span>
              <span>
                Active VMs:{' '}
                <strong className="text-cyan-400 font-bold">
                  {hostResources.active_sessions}/{hostResources.max_concurrent_sessions}
                </strong>
              </span>
              {hostResources.queued_sessions > 0 && (
                <>
                  <span className="text-slate-600">|</span>
                  <span className="text-amber-400 font-bold animate-pulse">
                    Queue: {hostResources.queued_sessions}
                  </span>
                </>
              )}
            </div>
          )}
          <span className="text-[#557899]">|</span>
          <span
            className={
              isVmPaused && isLiveStreaming
                ? 'text-amber-400 font-bold'
                : wsConnected
                ? 'text-[#2ecc71] font-bold'
                : session.id === 'standby'
                ? 'text-slate-400 font-bold'
                : 'text-[#00b4d8] font-bold'
            }
          >
            {isVmPaused && isLiveStreaming
              ? '⏸ VM EXECUTION PAUSED'
              : wsConnected
              ? '● LIVE KVM TAP ACTIVE'
              : session.id === 'standby'
              ? '○ STANDBY ENGINE READY'
              : '● VAULT REHYDRATED'}
          </span>
          <span className="text-[#557899]">|</span>
          <span className="text-[#799ab8]">SQLite: vault.db</span>
          <span className="text-[#557899]">|</span>
          <button
            onClick={() => setShowScoreProvenance(true)}
            className="text-[#00b4d8] hover:underline cursor-pointer transition-colors"
            title="Open Mathematical Threat Score Provenance"
          >
            Threat Provenance: {session.id === 'standby' ? 0 : verdict.score}/100 ⓘ
          </button>
        </div>
      </footer>

      {/* Detonation Finish & Forensic Artifacts Modal */}
      <DetonationFinishModal
        isOpen={isFinishModalOpen}
        onClose={() => setIsFinishModalOpen(false)}
        session={session}
        verdict={verdict}
        eventsCount={rawEvents.length}
        networkSinksCount={rawNetworkSinks.length}
        onDetonateNew={() => {
          setIsFinishModalOpen(false);
          setShowDetonateModal(true);
        }}
      />

      {/* Persistent Threat Vault Historical Runs Modal */}
      <SampleVaultModal
        isOpen={showVaultModal}
        onClose={() => setShowVaultModal(false)}
        onRehydrateSession={(bundle) => {
          rehydrateSession(bundle);
          setShowVaultModal(false);
        }}
      />

      {/* Embedded CyberChef Forensic Decoder Drawer */}
      <CyberChefDrawer
        isOpen={showCyberChef}
        onClose={() => setShowCyberChef(false)}
        sessionId={session.id}
        selectedPid={selectedPid}
      />

      {/* Interactive Cockpit Modals */}
      <ExportReportModal
        isOpen={showExportModal}
        onClose={() => setShowExportModal(false)}
        sampleName={session.sample?.name || 'sample.bin'}
        taskId={session.id}
        sessionId={session.id}
      />
      <MitreMatrixModal
        isOpen={showMitreModal}
        onClose={() => setShowMitreModal(false)}
      />
      <IocModal
        isOpen={showIocModal}
        onClose={() => setShowIocModal(false)}
      />
      <DownloadSampleModal
        isOpen={showDownloadModal}
        onClose={() => setShowDownloadModal(false)}
        sampleName={session.sample?.name || 'sample.bin'}
        sha256={session.sample?.sha256 || ''}
        sessionId={session.id}
        taskId={session.id}
      />
      <RestartTaskModal
        isOpen={showRestartModal}
        onClose={() => setShowRestartModal(false)}
        onRestart={() => restartScenario()}
      />
      <ForkSessionModal
        isOpen={showForkModal}
        onClose={() => setShowForkModal(false)}
        parentSessionId={session.id}
      />
      <DropPayloadModal
        isOpen={showDropPayloadModal}
        onClose={() => setShowDropPayloadModal(false)}
        sessionId={session.id}
        osProfile={session.osProfile}
        onDropped={(data) => {
          if (data?.sample_promoted && data?.sample_metadata && updateSessionSample) {
            updateSessionSample(data.sample_metadata);
          }
        }}
      />
      <RuleSynthesisModal
        isOpen={showRuleModal}
        onClose={() => setShowRuleModal(false)}
        sessionId={session.id}
      />
      <YaraGeneratorModal
        isOpen={showYaraGeneratorModal}
        onClose={() => setShowYaraGeneratorModal(false)}
        sessionId={session.id}
        sampleName={session.sample?.name || session.id}
        onSendToCyberChef={(payload) => {
          if (sendPayloadToCyberChef) sendPayloadToCyberChef(payload);
        }}
        showToast={showToast}
      />
      <CyberChefQuickBakeDrawer
        isOpen={showQuickBakeDrawer}
        onClose={() => setShowQuickBakeDrawer(false)}
        initialInput={quickBakeInitialInput}
        onSendToCyberChef={(payload, recipe) => {
          if (sendPayloadToCyberChef) sendPayloadToCyberChef(payload);
        }}
        showToast={showToast}
      />
      <LicenseInfoModal
        isOpen={showLicenseModal}
        onClose={() => setShowLicenseModal(false)}
      />
      <ScoreProvenancePopover
        verdict={verdict}
        isOpen={showScoreProvenance}
        onClose={() => setShowScoreProvenance(false)}
      />

      {/* Phase P4: Anti-Analysis Evasion Radar Scorecard Modal */}
      {showEvasionModal && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 bg-black/80 backdrop-blur-md z-50 flex items-center justify-center p-4 animate-in fade-in duration-150 select-none"
          onClick={() => setShowEvasionModal(false)}
        >
          <div
            id="evasion-radar-modal"
            onClick={(e) => e.stopPropagation()}
            className="bg-[#030712] border border-cyan-500/30 rounded-2xl w-full max-w-2xl max-h-[85vh] flex flex-col shadow-2xl shadow-cyan-950/40 text-slate-200 overflow-hidden font-mono animate-in zoom-in-95 duration-150"
          >
            {/* Header */}
            <div className="p-4 bg-[#071322] border-b border-[#143554] flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-500/25 flex items-center justify-center text-cyan-400 shadow-sm">
                  <ShieldAlert className="w-5 h-5 text-emerald-400" />
                </div>
                <div>
                  <h2 className="text-sm font-bold text-white tracking-wide">Anti-Analysis Evasion Radar</h2>
                  <p className="text-[11px] text-slate-400 font-sans">Real-time malware evasion detection &amp; hypervisor countermeasures</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowEvasionModal(false)}
                className="p-1 rounded-lg bg-[#071322] text-slate-400 hover:text-white border border-[#143554] text-xs px-2.5 cursor-pointer"
              >
                ✕
              </button>
            </div>

            {/* Body */}
            <div className="p-4 overflow-y-auto flex flex-col gap-4 text-xs">
              <div className="flex items-center justify-between p-3 rounded-xl bg-[#040c17] border border-[#143554]">
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-pulse" />
                  <span className="text-slate-300 font-bold">NEUTRALIZED EVASION TRICKS:</span>
                </div>
                <span className="text-sm font-black text-emerald-400 px-2.5 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30">
                  {evasionRadar?.thwarted_count || 0} THWARTED
                </span>
              </div>

              {/* List of Detected Tricks */}
              <div className="flex flex-col gap-2">
                <span className="text-[11px] text-slate-400 uppercase font-bold tracking-wider">
                  Detected Techniques & Hypervisor Countermeasures
                </span>
                {(evasionRadar?.tricks || []).map((trick, idx) => (
                  <div
                    key={`${trick.id}-${idx}`}
                    className="p-3 rounded-lg bg-[#06101e] border border-emerald-500/30 flex flex-col gap-1.5 shadow-sm"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-white flex items-center gap-1.5 text-[12px]">
                        <CheckCircle className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                        {trick.name}
                      </span>
                      <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-950/80 border border-emerald-500/40 text-emerald-300 font-semibold uppercase">
                        {trick.technique_id} • THWARTED
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 leading-normal">{trick.description}</p>
                    <div className="p-1.5 rounded bg-emerald-950/30 border border-emerald-500/20 text-[10.5px] text-emerald-300 flex items-center gap-1.5">
                      <span className="font-bold text-emerald-400">Countermeasure:</span>
                      <span>{trick.countermeasure}</span>
                    </div>
                  </div>
                ))}

                {(!evasionRadar?.tricks || evasionRadar.tricks.length === 0) && (
                  <div className="p-4 rounded-lg bg-[#06101e] border border-[#143554] text-slate-400 text-center italic text-xs">
                    No active evasion techniques triggered by guest processes yet.
                  </div>
                )}
              </div>

              {/* Defense Catalog */}
              <div className="flex flex-col gap-2 mt-2">
                <span className="text-[11px] text-slate-400 uppercase font-bold tracking-wider">
                  Built-in Hypervisor Evasion Shields
                </span>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[10.5px]">
                  <div className="p-2 rounded bg-[#040c17] border border-[#143554]">
                    <span className="text-cyan-400 font-bold block mb-0.5">⏱️ Hypervisor Time-Warp</span>
                    <span className="text-slate-400">Fast-forwards guest clock past malware Sleep() anti-analysis traps</span>
                  </div>
                  <div className="p-2 rounded bg-[#040c17] border border-[#143554]">
                    <span className="text-cyan-400 font-bold block mb-0.5">🧬 Zero-Spoofed PEB</span>
                    <span className="text-slate-400">Spoofs BeingDebugged & ProcessDebugPort to indicate no debugger</span>
                  </div>
                  <div className="p-2 rounded bg-[#040c17] border border-[#143554]">
                    <span className="text-cyan-400 font-bold block mb-0.5">🖱️ Synthetic Mouse Jitter</span>
                    <span className="text-slate-400">Injects natural bezier mouse trajectory and realistic human clicks</span>
                  </div>
                  <div className="p-2 rounded bg-[#040c17] border border-[#143554]">
                    <span className="text-cyan-400 font-bold block mb-0.5">🛡️ Sanitized ACPI & PCI IDs</span>
                    <span className="text-slate-400">Masquerades device drivers, vendor strings & hypervisor artifacts</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Footer */}
            <div className="p-3 bg-[#0c1f33] border-t border-[#143554] flex justify-end">
              <button
                onClick={() => setShowEvasionModal(false)}
                className="px-4 py-1.5 rounded-lg bg-[#143554] hover:bg-[#1c4a75] text-white text-xs font-bold transition-all cursor-pointer"
              >
                Close Radar
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Floating SOC Ticket Feedback Toast (Bottom-left to stay clear of Score gauge) */}
      {copyToast && (
        <div
          id="toast-soc-ticket-copied"
          className="fixed bottom-10 left-4 z-50 bg-[#071524] border border-cyan-400 text-cyan-200 px-4 py-2.5 rounded-lg shadow-2xl flex items-center gap-2 font-mono text-xs backdrop-blur-md"
        >
          <CheckCircle className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{copyToast}</span>
        </div>
      )}

      {/* Tactical Keybindings Help Modal (Vim Hotkeys) */}
      <KeybindingsHelpModal
        isOpen={showKeybindingsHelpModal}
        onClose={() => setShowKeybindingsHelpModal(false)}
      />

      {/* Terminate Session Confirmation Modal (x / X hotkey) */}
      {showConfirmTerminate && (
        <div
          role="dialog"
          aria-modal="true"
          id="modal-confirm-terminate"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150 select-none"
          onClick={() => setShowConfirmTerminate(false)}
        >
          <div
            className="bg-[#030712] border border-rose-500/40 rounded-2xl max-w-md w-full shadow-2xl shadow-rose-950/40 overflow-hidden flex flex-col font-sans text-slate-200 animate-in zoom-in-95 duration-150"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-3 px-6 py-4 border-b border-slate-800/80 bg-slate-950/70">
              <div className="w-10 h-10 rounded-xl bg-rose-500/10 border border-rose-500/30 flex items-center justify-center text-rose-400 shadow-sm shrink-0">
                <AlertCircle className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-sm font-bold text-white tracking-wide">
                  Terminate Micro-VM Detonation?
                </h3>
                <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                  Session: {session.id} ({session.sample?.name || (session as any).sampleName || 'sample'})
                </p>
              </div>
            </div>
            <div className="p-6">
              <p className="text-xs text-slate-300 leading-relaxed font-sans">
                This will immediately halt QEMU micro-VM execution, dismantle memory bridges, and persist complete telemetry, PCAP traces, and generated IOCs to the Threat Vault.
              </p>
            </div>
            <div className="border-t border-slate-800/80 bg-slate-950/70 px-6 py-3.5 flex items-center justify-end gap-2.5 font-mono text-xs">
              <button
                type="button"
                onClick={() => setShowConfirmTerminate(false)}
                className="px-3.5 py-1.5 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-slate-200 font-semibold cursor-pointer transition-colors"
              >
                Cancel (Esc)
              </button>
              <button
                type="button"
                id="btn-confirm-terminate"
                onClick={() => {
                  setShowConfirmTerminate(false);
                  terminateSession();
                }}
                className="px-4 py-1.5 rounded-xl bg-gradient-to-r from-rose-600 to-red-600 hover:from-rose-500 hover:to-red-500 text-white font-bold cursor-pointer transition-all shadow-[0_0_12px_rgba(244,63,94,0.35)] flex items-center gap-1.5 active:scale-95"
              >
                <span>🛑 Terminate Session</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
