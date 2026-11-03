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

export interface KeyframeItem {
  index?: number;
  relative_sec: number;
  label?: string;
  data_uri?: string;
  data_url?: string;
}

function createMockSvgKeyframe(title: string, lines: string[], color: string = '#06b6d4'): string {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="800" height="480" viewBox="0 0 800 480">
    <rect width="100%" height="100%" fill="#0a0f1d"/>
    <rect x="20" y="20" width="760" height="440" rx="8" fill="#030712" stroke="#1e293b" stroke-width="2"/>
    <rect x="20" y="20" width="760" height="32" rx="8" fill="#0f172a"/>
    <circle cx="42" cy="36" r="5" fill="#ef4444"/>
    <circle cx="58" cy="36" r="5" fill="#f59e0b"/>
    <circle cx="74" cy="36" r="5" fill="#10b981"/>
    <text x="96" y="40" fill="#94a3b8" font-family="monospace" font-size="12" font-weight="bold">MALVIM GUEST CONSOLE - QEMU KVM</text>
    <text x="40" y="90" fill="${color}" font-family="monospace" font-size="16" font-weight="bold">${title}</text>
    ${lines
      .map(
        (line, idx) =>
          `<text x="40" y="${130 + idx * 28}" fill="#e2e8f0" font-family="monospace" font-size="13">${line}</text>`
      )
      .join('')}
  </svg>`;
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
}

const DEMO_KEYFRAMES: KeyframeItem[] = [
  {
    index: 0,
    relative_sec: 0.1,
    label: 'Guest Boot & Dropper Exec',
    data_uri: createMockSvgKeyframe('T+0.1s: Guest Shell Spawn', [
      'guest-vm:~$ chmod +x /tmp/sample.elf',
      'guest-vm:~$ ./sample.elf --daemon --stealth',
      '[i] VirtIO telemetry stream initialized (seq 1)',
      '[i] Process 1042 spawned PID 1043',
    ]),
  },
  {
    index: 1,
    relative_sec: 2.1,
    label: 'C2 DNS Beaconing',
    data_uri: createMockSvgKeyframe(
      'T+2.1s: C2 Network Beaconing',
      [
        'guest-vm:~$ [net] getaddrinfo("beacon.darkorbit.xyz")',
        '[DNS] Query A beacon.darkorbit.xyz -> FakeNet DNS Sink 192.168.100.1',
        '[TLS] Connecting to 192.168.100.1:443 (ALPN: http/1.1)',
        '[IDS] Alert: ET MALWARE Suspicious Dynamic DNS Query',
      ],
      '#ef4444'
    ),
  },
  {
    index: 2,
    relative_sec: 3.8,
    label: 'Stage 2 Ingress Drop',
    data_uri: createMockSvgKeyframe(
      'T+3.8s: Stage 2 Payload Drop',
      [
        'guest-vm:~$ [http] GET /stage2.bin (200 OK, 38912 bytes)',
        '[IO] Writing payload to /tmp/.xmr_daemon (0755)',
        '[pe-sieve] Scanning memory pages for injected shellcode...',
        '[ALERT] Ingress Tool Transfer detected (MITRE T1105)',
      ],
      '#f59e0b'
    ),
  },
  {
    index: 3,
    relative_sec: 6.0,
    label: 'Miner Active & Persistence',
    data_uri: createMockSvgKeyframe(
      'T+6.0s: Cryptominer Running',
      [
        'guest-vm:~$ /tmp/.xmr_daemon --stratum=pool.supportxmr.com',
        '[CRON] Injected @reboot /tmp/.xmr_daemon to /etc/crontabs/root',
        '[CPU] Micro-VM Core 0: 98% utilization (CryptoNight hash loop)',
        '[VERDICT] MALICIOUS (Score 95/100, 9 MITRE techniques)',
      ],
      '#ef4444'
    ),
  },
];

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
  const [timeTravelTime, setTimeTravelTime] = useState<number | null>(null);
  const [keyframes, setKeyframes] = useState<KeyframeItem[]>(DEMO_KEYFRAMES);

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

  // Synchronous Keyframe Polling
  useEffect(() => {
    if (currentSessionId === 'demo') {
      setKeyframes(DEMO_KEYFRAMES);
      return;
    }

    const fetchKeyframes = () => {
      fetch(`/api/v1/sessions/${currentSessionId}/keyframes`)
        .then((res) => res.json())
        .then((data) => {
          if (data && Array.isArray(data.keyframes)) {
            setKeyframes(data.keyframes);
          }
        })
        .catch(() => {});
    };

    fetchKeyframes();
    const interval = window.setInterval(fetchKeyframes, 3500);
    return () => clearInterval(interval);
  }, [currentSessionId]);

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
      setTimeTravelTime(null);
      setKeyframes(newSessionId === 'demo' ? DEMO_KEYFRAMES : []);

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
    setTimeTravelTime(null);
    setSession((prev) => ({
      ...prev,
      status: 'interacting',
      timeRemainingSec: 120,
      durationSec: 120,
    }));
    triggerNotification('Simulation reset to T+0.0s');
  }, [triggerNotification]);

  // Rehydrate a historical session from the Threat Vault
  const rehydrateSession = useCallback(
    (vaultEntry: any) => {
      const bundle = vaultEntry.full_bundle || vaultEntry;
      const sessionId = vaultEntry.session_id || bundle.session_id || 'vault_session';

      // Terminate any active SSE / WS connections
      if (sseRef.current) {
        sseRef.current.close();
        sseRef.current = null;
      }
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }

      setCurrentSessionId(sessionId);

      // Rehydrate raw events
      const rawEvs: AnalysisEvent[] = Array.isArray(bundle.events)
        ? bundle.events.map((e: any, idx: number) => ({
            seq: e.seq ?? idx + 1,
            timestamp_ns: e.timestamp_ns ?? Date.now() * 1000000,
            timestamp_iso: e.timestamp_iso || new Date().toISOString(),
            relative_sec: typeof e.relative_sec === 'number' ? e.relative_sec : 0,
            category: e.category || 'system',
            action: e.action || 'unknown',
            actor: e.actor || { pid: 0, exe: '', cmdline: '' },
            target: e.target,
            tags: e.tags || [],
            severity: e.severity || 'info',
            source: e.source || 'vault_archive',
          }))
        : [];

      setEvents(rawEvs);

      // Rehydrate network sinks
      const rawSinks: NetworkSinkEntry[] = Array.isArray(bundle.network_sinks)
        ? bundle.network_sinks
        : [];
      setNetworkSinks(rawSinks);

      // Rehydrate keyframes
      const rawKfs: KeyframeItem[] = Array.isArray(bundle.keyframes)
        ? bundle.keyframes
        : [];
      setKeyframes(rawKfs);

      // Rehydrate verdict
      if (bundle.verdict) {
        setLiveVerdict({
          verdict: bundle.verdict.verdict || vaultEntry.verdict_severity || 'SUSPICIOUS',
          score: bundle.verdict.score ?? vaultEntry.verdict_score ?? 50,
          confidence: bundle.verdict.confidence ?? vaultEntry.verdict_confidence ?? 1.0,
          detectedSignatures: bundle.verdict.detectedSignatures || vaultEntry.detected_signatures || [],
          mitreTechniques: bundle.verdict.mitreTechniques || vaultEntry.mitre_techniques || [],
          extractedConfigs: bundle.verdict.extractedConfigs,
        });
      }

      // Populate session info
      setSession({
        id: sessionId,
        sample: {
          name: vaultEntry.sample_name || bundle.sample_name || 'sample.bin',
          sizeBytes: vaultEntry.sample_size || bundle.sample_size || 0,
          sha256: vaultEntry.sample_sha256 || bundle.sample_sha256 || '',
          md5: vaultEntry.sample_md5 || bundle.sample_md5 || '',
          mimeType: 'application/octet-stream',
          architecture: vaultEntry.os_profile || 'linux_alpine',
        },
        status: 'completed',
        durationSec: 120,
        timeRemainingSec: 0,
        isAirGapped: true,
        kvmAccelerated: true,
        vncUrl: '',
        eventsWsUrl: '',
        startedAt: vaultEntry.created_at_iso || new Date().toISOString(),
        osProfile: vaultEntry.os_profile || 'linux_alpine',
      });

      // Jump playback scrubber to maximum event timestamp
      const maxT = rawEvs.reduce((max, ev) => Math.max(max, ev.relative_sec), 0);
      setTimeTravelTime(maxT > 0 ? maxT : 120);
      setSelectedPid(null);
      setConnectionMode('demo');
      triggerNotification(`Rehydrated detonation ${sessionId} from Threat Vault`);
    },
    [triggerNotification]
  );

  // Elapsed real-time and effective scrubber timestamp
  const liveElapsedSec = Math.max(0, session.durationSec - session.timeRemainingSec);
  const effectiveTime = timeTravelTime !== null ? timeTravelTime : liveElapsedSec;

  // Filtered timeline data at effective time (or live)
  const timeTravelEvents = useMemo(() => {
    if (timeTravelTime === null) return events;
    return events.filter((e) => e.relative_sec <= timeTravelTime);
  }, [events, timeTravelTime]);

  const timeTravelNetworkSinks = useMemo(() => {
    if (timeTravelTime === null) return networkSinks;
    return networkSinks.filter((s) => s.relative_sec <= timeTravelTime);
  }, [networkSinks, timeTravelTime]);

  // Computed process tree
  const processTree = useMemo<ProcessNode[]>(() => {
    if (connectionMode === 'demo') {
      return buildProcessTree(timeTravelEvents);
    }
    return buildLiveProcessTree(timeTravelEvents);
  }, [timeTravelEvents, connectionMode]);

  // Filtered event list
  const filteredEvents = useMemo(() => {
    return timeTravelEvents.filter((ev) => {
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
  }, [timeTravelEvents, selectedPid, selectedCategory, searchQuery]);

  // Verdict calculation
  const verdict = useMemo<VerdictSummary>(() => {
    if (liveVerdict) return liveVerdict;
    if (events.length < 5) return INITIAL_VERDICT;
    return FINAL_VERDICT;
  }, [liveVerdict, events.length]);

  return {
    session,
    events: timeTravelEvents,
    rawEvents: events,
    filteredEvents,
    networkSinks: timeTravelNetworkSinks,
    rawNetworkSinks: networkSinks,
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
    rehydrateSession,
    isFinishModalOpen,
    setIsFinishModalOpen,
    timeTravelTime,
    setTimeTravelTime,
    effectiveTime,
    liveElapsedSec,
    keyframes,
  };
}
