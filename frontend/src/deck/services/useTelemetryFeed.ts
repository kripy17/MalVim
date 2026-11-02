import { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import {
  AnalysisEvent,
  NetworkSinkEntry,
  ProcessNode,
  SessionInfo,
  VerdictSummary,
  EventCategory,
} from '../../types/telemetry';
import {
  RAW_MOCK_EVENTS,
  RAW_NETWORK_SINKS,
  INITIAL_VERDICT,
  FINAL_VERDICT,
  buildProcessTree,
  buildLiveProcessTree,
} from './mockFeed';

const INITIAL_SESSION: SessionInfo = {
  id: 'sess_8f91a2bc',
  sample: {
    name: 'sample.elf',
    sizeBytes: 142848,
    sha256: '7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069',
    md5: 'e2fc714c4727ee9395f324cd2e7f331f',
    mimeType: 'application/x-pie-executable',
    architecture: 'x86_64 Linux LSB',
  },
  status: 'interacting',
  durationSec: 120,
  timeRemainingSec: 120,
  isAirGapped: true,
  kvmAccelerated: true,
  vncUrl: 'ws://127.0.0.1:6080',
  eventsWsUrl: 'ws://127.0.0.1:8000/ws/events',
  startedAt: new Date().toISOString(),
  osProfile: 'linux_alpine',
};

export function useTelemetryFeed(initialSessionId?: string) {
  const urlSessionId = typeof window !== 'undefined'
    ? new URLSearchParams(window.location.search).get('session')
    : null;
  const activeSessionId = initialSessionId || urlSessionId || 'demo';

  const [currentSessionId, setCurrentSessionId] = useState<string>(activeSessionId);
  const [session, setSession] = useState<SessionInfo>({
    ...INITIAL_SESSION,
    id: activeSessionId !== 'demo' ? activeSessionId : INITIAL_SESSION.id,
  });
  const [events, setEvents] = useState<AnalysisEvent[]>([]);
  const [networkSinks, setNetworkSinks] = useState<NetworkSinkEntry[]>([]);
  const [selectedPid, setSelectedPid] = useState<number | null>(null);
  const [selectedCategory, setSelectedCategory] = useState<EventCategory | 'all'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [isLiveStreaming, setIsLiveStreaming] = useState(true);
  const [connectionMode, setConnectionMode] = useState<'demo' | 'live_ws'>(
    activeSessionId !== 'demo' ? 'live_ws' : 'demo'
  );
  const [wsConnected, setWsConnected] = useState(false);
  const [showNotification, setShowNotification] = useState<string | null>(null);
  const [isFinishModalOpen, setIsFinishModalOpen] = useState(false);
  const [liveVerdict, setLiveVerdict] = useState<VerdictSummary | null>(null);

  const eventIndexRef = useRef(0);
  const wsRef = useRef<WebSocket | null>(null);
  const sseRef = useRef<EventSource | null>(null);

  // Trigger transient toast/pill notification
  const triggerNotification = useCallback((msg: string) => {
    setShowNotification(msg);
    setTimeout(() => {
      setShowNotification((prev) => (prev === msg ? null : prev));
    }, 2800);
  }, []);

  // Countdown timer effect
  useEffect(() => {
    if (session.status !== 'interacting' && session.status !== 'running') {
      return;
    }

    const interval = window.setInterval(() => {
      setSession((prev) => {
        if (prev.timeRemainingSec <= 1) {
          triggerNotification('Analysis countdown expired. Session terminating.');
          if (currentSessionId !== 'demo') {
            fetch(`/api/v1/sessions/${currentSessionId}/terminate`, { method: 'POST' }).catch(() => {});
            fetch(`/api/v1/sessions/${currentSessionId}/verdict`)
              .then((r) => r.json())
              .then((v) => {
                if (v && v.verdict) {
                  setLiveVerdict({
                    verdict: v.verdict,
                    score: v.score ?? 0,
                    confidence: v.confidence ?? 1.0,
                    detectedSignatures: v.detectedSignatures || [],
                    mitreTechniques: v.mitreTechniques || [],
                    extractedConfigs: v.extractedConfigs,
                  });
                }
              })
              .catch(() => {});
          }
          setTimeout(() => {
            setSession((s) => ({ ...s, status: 'completed' }));
            setIsFinishModalOpen(true);
          }, 1200);
          return { ...prev, timeRemainingSec: 0, status: 'terminating' };
        }
        return { ...prev, timeRemainingSec: prev.timeRemainingSec - 1 };
      });
    }, 1000);

    return () => clearInterval(interval);
  }, [session.status, currentSessionId, triggerNotification]);

  // Demo event streaming simulator
  useEffect(() => {
    if (connectionMode !== 'demo' || !isLiveStreaming) return;

    // Reset initial events if empty
    if (events.length === 0 && eventIndexRef.current === 0) {
      setEvents(RAW_MOCK_EVENTS.slice(0, 3));
      eventIndexRef.current = 3;
    }

    const streamInterval = window.setInterval(() => {
      if (eventIndexRef.current < RAW_MOCK_EVENTS.length) {
        const nextEvent = RAW_MOCK_EVENTS[eventIndexRef.current];
        eventIndexRef.current += 1;
        setEvents((prev) => [...prev, nextEvent]);

        // Synchronize network sinks if relevant
        const matchingSinks = RAW_NETWORK_SINKS.filter(
          (s) => s.relative_sec <= nextEvent.relative_sec
        );
        setNetworkSinks(matchingSinks);
      }
    }, 1800);

    return () => clearInterval(streamInterval);
  }, [connectionMode, isLiveStreaming, events.length]);

  // Real SSE & WebSocket connection handler
  useEffect(() => {
    if (connectionMode !== 'live_ws') {
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
      if (sseRef.current) {
        sseRef.current.close();
        sseRef.current = null;
      }
      setWsConnected(false);
      return;
    }

    // If active session ID is given, use Server-Sent Events (SSE)
    if (currentSessionId !== 'demo') {
      const sseUrl = `/api/v1/sessions/${currentSessionId}/events`;
      const sse = new EventSource(sseUrl);
      sseRef.current = sse;

      sse.onopen = () => {
        setWsConnected(true);
        triggerNotification(`Connected to Live MalVim Session (${currentSessionId})`);
      };

      sse.onmessage = (msgEvent) => {
        try {
          const raw = JSON.parse(msgEvent.data);
          const ev: AnalysisEvent = {
            seq: raw.seq || 0,
            timestamp_ns: raw.timestamp_ns || Date.now() * 1000000,
            timestamp_iso: new Date().toISOString(),
            relative_sec: raw.relative_sec || 0,
            category: raw.category || 'system',
            action: raw.action || 'unknown',
            actor: raw.actor || { pid: 0, exe: '', cmdline: '' },
            target: raw.target,
            tags: raw.tags || [],
            severity: raw.severity || 'info',
            source: raw.source || 'virtio_serial',
          };
          setEvents((prev) => [...prev, ev]);
        } catch (e) {
          console.error('Failed to parse SSE event:', e);
        }
      };

      sse.onerror = () => {
        setWsConnected(false);
        // Do not force fallback to demo; allow EventSource to reconnect or await guest boot
      };

      // Also poll network sinks periodically so live table reflects incoming flows
      const pollNetwork = () => {
        fetch(`/api/v1/sessions/${currentSessionId}/network`)
          .then((res) => res.json())
          .then((data) => {
            if (Array.isArray(data)) setNetworkSinks(data);
          })
          .catch(() => {});
      };
      pollNetwork();
      const networkInterval = window.setInterval(pollNetwork, 2000);

      return () => {
        sse.close();
        clearInterval(networkInterval);
      };
    }

    // Fallback WebSocket connection handler
    try {
      const ws = new WebSocket(session.eventsWsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        setWsConnected(true);
        triggerNotification('Connected to Live MalVim Telemetry Gateway');
      };

      ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          if (data.type === 'analysis_event') {
            setEvents((prev) => [...prev, data.event]);
          } else if (data.type === 'session_state') {
            setSession((prev) => ({ ...prev, ...data.session }));
          }
        } catch (e) {
          console.error('Failed to parse WebSocket event:', e);
        }
      };

      ws.onclose = () => {
        setWsConnected(false);
      };

      ws.onerror = () => {
        setWsConnected(false);
      };

      return () => {
        ws.close();
      };
    } catch {
      setWsConnected(false);
    }
  }, [connectionMode, currentSessionId, session.eventsWsUrl, triggerNotification]);

  // Switch session dynamically (e.g. on new sample detonation)
  const switchSession = useCallback(
    (newSessionId: string, sampleInfo?: any, vncPort?: number, osProfile?: any) => {
      // Close previous SSE / WS connections if any
      if (sseRef.current) {
        sseRef.current.close();
        sseRef.current = null;
      }
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }

      setEvents([]);
      setNetworkSinks([]);
      setSelectedPid(null);
      setCurrentSessionId(newSessionId);
      setIsFinishModalOpen(false);
      setLiveVerdict(null);

      setSession((prev) => ({
        ...prev,
        id: newSessionId,
        sample: sampleInfo
          ? {
              name: sampleInfo.name || prev.sample.name,
              sizeBytes: sampleInfo.size_bytes || sampleInfo.sizeBytes || prev.sample.sizeBytes,
              sha256: sampleInfo.hashes?.sha256 || sampleInfo.sha256 || prev.sample.sha256,
              md5: sampleInfo.hashes?.md5 || sampleInfo.md5 || prev.sample.md5,
              mimeType: sampleInfo.mime_type || sampleInfo.mimeType || prev.sample.mimeType,
              architecture: sampleInfo.architecture || prev.sample.architecture,
            }
          : prev.sample,
        status: 'interacting',
        timeRemainingSec: 120,
        durationSec: 120,
        vncUrl: `ws://127.0.0.1:${vncPort || 6080}`,
        osProfile: osProfile || prev.osProfile || 'linux_alpine',
      }));

      setConnectionMode('live_ws');
      triggerNotification(`Detonation started: ${newSessionId}`);
    },
    [triggerNotification]
  );

  // Extend countdown by 60 seconds
  const extendTime = useCallback(() => {
    setSession((prev) => {
      const nextRemaining = prev.timeRemainingSec + 60;
      const nextDuration = prev.durationSec + 60;
      triggerNotification('+60s added to analysis session');
      return {
        ...prev,
        timeRemainingSec: nextRemaining,
        durationSec: nextDuration,
        status: prev.status === 'terminating' ? 'interacting' : prev.status,
      };
    });
  }, [triggerNotification]);

  // Terminate session
  const terminateSession = useCallback(() => {
    setSession((prev) => ({
      ...prev,
      status: 'terminating',
      timeRemainingSec: 0,
    }));
    triggerNotification('Session terminated. Unlinking COW overlay.');

    if (currentSessionId !== 'demo') {
      fetch(`/api/v1/sessions/${currentSessionId}/terminate`, { method: 'POST' }).catch(() => {});
      fetch(`/api/v1/sessions/${currentSessionId}/verdict`)
        .then((r) => r.json())
        .then((v) => {
          if (v && v.verdict) {
            setLiveVerdict({
              verdict: v.verdict,
              score: v.score ?? 0,
              confidence: v.confidence ?? 1.0,
              detectedSignatures: v.detectedSignatures || [],
              mitreTechniques: v.mitreTechniques || [],
              extractedConfigs: v.extractedConfigs,
            });
          }
        })
        .catch(() => {});
    }

    setTimeout(() => {
      setSession((prev) => ({ ...prev, status: 'completed' }));
      setIsFinishModalOpen(true);
    }, 1200);
  }, [currentSessionId, triggerNotification]);

  // Reset or restart simulation
  const restartScenario = useCallback(() => {
    eventIndexRef.current = 0;
    setEvents([]);
    setNetworkSinks([]);
    setSelectedPid(null);
    setSession((prev) => ({
      ...prev,
      status: 'interacting',
      timeRemainingSec: 120,
      durationSec: 120,
    }));
    triggerNotification('Simulation reset to T+0.0s');
  }, [triggerNotification]);

  // Computed process tree
  const processTree = useMemo<ProcessNode[]>(() => {
    if (connectionMode === 'demo') {
      return buildProcessTree(events);
    }
    return buildLiveProcessTree(events);
  }, [events, connectionMode]);

  // Filtered event list
  const filteredEvents = useMemo(() => {
    return events.filter((ev) => {
      if (selectedPid !== null && ev.actor.pid !== selectedPid) {
        return false;
      }
      if (selectedCategory !== 'all' && ev.category !== selectedCategory) {
        return false;
      }
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchesAction = ev.action.toLowerCase().includes(q);
        const matchesExe = ev.actor.exe.toLowerCase().includes(q);
        const matchesCmd = ev.actor.cmdline.toLowerCase().includes(q);
        const matchesTarget =
          (ev.target?.path && ev.target.path.toLowerCase().includes(q)) ||
          (ev.target?.domain && ev.target.domain.toLowerCase().includes(q)) ||
          (ev.target?.addr && ev.target.addr.includes(q)) ||
          (ev.target?.rule && ev.target.rule.toLowerCase().includes(q));
        const matchesTag = ev.tags.some((t) => t.toLowerCase().includes(q));
        return matchesAction || matchesExe || matchesCmd || matchesTarget || matchesTag;
      }
      return true;
    });
  }, [events, selectedPid, selectedCategory, searchQuery]);

  // Verdict calculation
  const verdict = useMemo<VerdictSummary>(() => {
    if (liveVerdict) return liveVerdict;
    if (events.length < 5) return INITIAL_VERDICT;
    return FINAL_VERDICT;
  }, [liveVerdict, events.length]);

  return {
    session,
    events,
    filteredEvents,
    networkSinks,
    processTree,
    selectedPid,
    setSelectedPid,
    selectedCategory,
    setSelectedCategory,
    searchQuery,
    setSearchQuery,
    isLiveStreaming,
    setIsLiveStreaming,
    connectionMode,
    setConnectionMode,
    wsConnected,
    verdict,
    showNotification,
    extendTime,
    terminateSession,
    restartScenario,
    switchSession,
    isFinishModalOpen,
    setIsFinishModalOpen,
  };
}
