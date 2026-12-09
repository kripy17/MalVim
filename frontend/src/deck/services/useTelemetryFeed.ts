import { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import {
  AnalysisEvent,
  NetworkSinkEntry,
  ProcessNode,
  SessionInfo,
  VerdictSummary,
  EventCategory,
} from '../../types/telemetry';
import { buildLiveProcessTree } from './processTreeBuilder';
import { getAuthenticatedSseUrl, getAuthenticatedVncUrl } from '../../utils/authClient';

export interface KeyframeItem {
  index?: number;
  relative_sec: number;
  label?: string;
  data_uri?: string;
  data_url?: string;
}

const CLEAN_BASELINE_VERDICT: VerdictSummary = {
  verdict: 'CLEAN',
  confidence: 1.0,
  score: 0,
  detectedSignatures: [],
  mitreTechniques: [],
  extractedConfigs: undefined,
  score_breakdown: [],
  blind_spots: [],
};

const STANDBY_SESSION: SessionInfo = {
  id: 'standby',
  sample: {
    name: 'Awaiting Detonation',
    sizeBytes: 0,
    sha256: '',
    md5: '',
    mimeType: '',
    architecture: '',
  },
  status: 'standby',
  durationSec: 300,
  timeRemainingSec: 300,
  isAirGapped: true,
  networkMode: 'airgapped',
  kvmAccelerated: true,
  vncUrl: '',
  eventsWsUrl: '',
  startedAt: new Date().toISOString(),
  osProfile: 'linux_alpine',
  isManualStop: false,
};

function normalizeOsProfile(
  raw?: unknown,
  fallback: SessionInfo['osProfile'] = 'linux_alpine'
): SessionInfo['osProfile'] {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  let clean = raw.trim().toLowerCase();
  if (clean.startsWith('osprofile.')) {
    clean = clean.slice('osprofile.'.length);
  }
  return (clean || fallback) as SessionInfo['osProfile'];
}

export function useTelemetryFeed(initialSessionId?: string) {
  const urlSessionId =
    typeof window !== 'undefined'
      ? new URLSearchParams(window.location.search).get('session')
      : null;
  const storedSessionId =
    typeof window !== 'undefined'
      ? sessionStorage.getItem('malvim_active_session_id')
      : null;
  const activeSessionId = initialSessionId || urlSessionId || storedSessionId || 'standby';

  const [currentSessionId, setCurrentSessionId] = useState<string>(activeSessionId);
  const [session, setSession] = useState<SessionInfo>({
    ...STANDBY_SESSION,
    id: activeSessionId,
    status: activeSessionId !== 'standby' ? 'interacting' : 'standby',
  });

  const [events, setEvents] = useState<AnalysisEvent[]>([]);
  const [networkSinks, setNetworkSinks] = useState<NetworkSinkEntry[]>([]);
  const [keyframes, setKeyframes] = useState<KeyframeItem[]>([]);
  const [droppedArtifacts, setDroppedArtifacts] = useState<any[]>([]);
  const [selectedPid, setSelectedPid] = useState<number | null>(null);
  const [selectedCategory, setSelectedCategory] = useState<EventCategory | 'all'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [isLiveStreaming, setIsLiveStreaming] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [showNotification, setShowNotification] = useState<string | null>(null);
  const [isFinishModalOpen, setIsFinishModalOpen] = useState(false);
  const [liveVerdict, setLiveVerdict] = useState<VerdictSummary | null>(null);
  const [timeTravelTime, setTimeTravelTime] = useState<number | null>(null);

  const sseRef = useRef<EventSource | null>(null);
  const rehydratedSessionIdRef = useRef<string | null>(null);

  // Transient pill notifications
  const triggerNotification = useCallback((msg: string) => {
    setShowNotification(msg);
    setTimeout(() => {
      setShowNotification((prev) => (prev === msg ? null : prev));
    }, 2800);
  }, []);

  // Countdown timer guardian
  useEffect(() => {
    if (session.status !== 'interacting' && session.status !== 'running') {
      return;
    }

    const interval = window.setInterval(() => {
      setSession((prev) => {
        if (prev.isManualStop || prev.timeRemainingSec <= 0 || prev.durationSec <= 0) {
          return prev;
        }
        if (prev.timeRemainingSec <= 1) {
          triggerNotification('Analysis timeout reached. Teardown initiated.');
          if (currentSessionId !== 'standby') {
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
                    score_breakdown: v.score_breakdown || [],
                    blind_spots: v.blind_spots || [],
                    capa: v.capa,
                    evasionScorecard: v.evasionScorecard,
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

  // Probe session status on load or ID switch before enabling SSE/polling
  useEffect(() => {
    if (currentSessionId === 'standby') {
      setIsLiveStreaming(false);
      setWsConnected(false);
      return;
    }
    if (rehydratedSessionIdRef.current === currentSessionId) {
      return;
    }

    let cancelled = false;
    fetch(`/api/v1/sessions/${currentSessionId}`)
      .then(async (res) => {
        if (cancelled) return;
        if (!res.ok) {
          const vRes = await fetch(`/api/v1/vault/${currentSessionId}`);
          if (!cancelled && vRes.ok) {
            const vaultData = await vRes.json();
            rehydrateSession(vaultData);
          } else if (!cancelled) {
            setIsLiveStreaming(false);
          }
          return;
        }
        const data = await res.json();
        if (cancelled) return;
        const state = data?.session?.state || data?.status;
        if (data?.source === 'vault' || state === 'completed') {
          const vRes = await fetch(`/api/v1/vault/${currentSessionId}`);
          if (!cancelled && vRes.ok) {
            const vaultData = await vRes.json();
            rehydrateSession(vaultData);
            return;
          }
        }
        const sessObj = data?.session || data;
        const isManual = Boolean(
          sessObj?.is_manual_stop ||
          (sessObj?.time_remaining_sec !== undefined && sessObj.time_remaining_sec <= 0) ||
          (sessObj?.timeout_sec !== undefined && sessObj.timeout_sec <= 0) ||
          data?.manual_stop
        );
        const resolvedSampleName = data?.sample_name || sessObj?.sample_name;
        const sampleHashes = data?.sample_hashes || {};
        const resolvedOsProfile = normalizeOsProfile(
          data?.os_profile ?? sessObj?.os_profile ?? data?.architecture,
          undefined
        );
        const resolvedVncUrl = getAuthenticatedVncUrl(
          currentSessionId,
          data?.vnc_path || data?.vnc_url
        );
        const resolvedNetModeRaw = (data?.network_mode ?? sessObj?.network_mode ?? '') as string;
        const resolvedNetMode: 'airgapped' | 'controlled_egress' | 'offline' | undefined =
          resolvedNetModeRaw === 'airgapped' || resolvedNetModeRaw === 'controlled_egress' || resolvedNetModeRaw === 'offline'
            ? resolvedNetModeRaw
            : undefined;
        setSession((prev) => {
          const nextNetMode = resolvedNetMode ?? prev.networkMode ?? 'airgapped';
          return {
          ...prev,
          id: currentSessionId,
          vncUrl: resolvedVncUrl || prev.vncUrl,
          osProfile: resolvedOsProfile || prev.osProfile || 'linux_alpine',
          networkMode: nextNetMode,
          isAirGapped: nextNetMode !== 'controlled_egress',
          parent_session_id: data?.session?.parent_session_id || data?.parent_session_id || prev.parent_session_id,
          fork_metadata: data?.session?.fork_metadata || data?.fork_metadata || prev.fork_metadata,
          sample: resolvedSampleName
            ? {
                ...prev.sample,
                name: resolvedSampleName,
                md5: sampleHashes?.md5 || prev.sample?.md5,
                sha256: sampleHashes?.sha256 || prev.sample?.sha256,
                sizeBytes: data?.sample_size_bytes || prev.sample?.sizeBytes || 0,
                architecture:
                  prev.sample?.architecture || resolvedOsProfile || prev.osProfile || 'linux_alpine',
              }
            : {
                ...prev.sample,
                architecture:
                  prev.sample?.architecture || resolvedOsProfile || prev.osProfile || '',
              },
          isManualStop: isManual ? true : prev.isManualStop,
          timeRemainingSec: isManual ? -1 : (sessObj?.time_remaining_sec ?? prev.timeRemainingSec),
          durationSec: isManual ? -1 : (sessObj?.duration_sec ?? prev.durationSec),
        };
        });
        setIsLiveStreaming(true);
      })
      .catch(() => {
        if (!cancelled) {
          setIsLiveStreaming(false);
        }
      });

    return () => {
      cancelled = true;
    };
    // rehydrateSession is declared below and stabilized via useCallback
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [currentSessionId]);

  // Live SSE Telemetry Stream & Polling
  useEffect(() => {
    if (currentSessionId === 'standby' || !isLiveStreaming) {
      if (sseRef.current) {
        sseRef.current.close();
        sseRef.current = null;
      }
      setWsConnected(false);
      return;
    }

    const sseUrl = getAuthenticatedSseUrl(`/api/v1/sessions/${currentSessionId}/events`);
    const sse = new EventSource(sseUrl);
    sseRef.current = sse;

    sse.onopen = () => {
      setWsConnected(true);
      triggerNotification(`VirtIO tap connected: ${currentSessionId}`);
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
        const targetPath = ev.target?.path;
        if (
          targetPath &&
          (ev.tags.includes('sample_root') || ev.tags.includes('execution:entry'))
        ) {
          const baseName = targetPath.split(/[\\/]/).pop() || targetPath;
          setSession((prev) =>
            prev.sample?.name === 'Awaiting Detonation' || prev.sample?.name === 'clean_interactive_vm'
              ? { ...prev, sample: { ...prev.sample, name: baseName } }
              : prev
          );
        }
      } catch (e) {
        console.error('Failed to parse SSE telemetry event:', e);
      }
    };

    sse.onerror = () => {
      setWsConnected(false);
    };

    // Poll live network flows
    const pollNetwork = () => {
      fetch(`/api/v1/sessions/${currentSessionId}/network`)
        .then((res) => res.json())
        .then((data) => {
          if (Array.isArray(data)) setNetworkSinks(data);
        })
        .catch(() => {});
    };
    pollNetwork();
    const networkInterval = window.setInterval(pollNetwork, 2500);

    // Poll live visual keyframes
    const pollKeyframes = () => {
      fetch(`/api/v1/sessions/${currentSessionId}/keyframes`)
        .then((res) => res.json())
        .then((data) => {
          if (data && Array.isArray(data.keyframes)) {
            setKeyframes(data.keyframes);
          }
        })
        .catch(() => {});
    };
    pollKeyframes();
    const keyframesInterval = window.setInterval(pollKeyframes, 4000);

    // Poll live ATT&CK verdict
    const pollVerdict = () => {
      fetch(`/api/v1/sessions/${currentSessionId}/verdict`)
        .then((res) => res.json())
        .then((v) => {
          if (v && v.verdict) {
            setLiveVerdict({
              verdict: v.verdict,
              score: v.score ?? 0,
              confidence: v.confidence ?? 1.0,
              detectedSignatures: v.detectedSignatures || [],
              mitreTechniques: v.mitreTechniques || [],
              extractedConfigs: v.extractedConfigs,
              score_breakdown: v.score_breakdown || [],
              blind_spots: v.blind_spots || [],
              capa: v.capa,
              evasionScorecard: v.evasionScorecard,
            });
          }
        })
        .catch(() => {});
    };
    pollVerdict();
    const verdictInterval = window.setInterval(pollVerdict, 3500);

    return () => {
      sse.close();
      clearInterval(networkInterval);
      clearInterval(keyframesInterval);
      clearInterval(verdictInterval);
    };
  }, [currentSessionId, isLiveStreaming, triggerNotification]);

  // Dynamic session dispatcher (upload new binary/URL)
  const switchSession = useCallback(
    (
      newSessionId: string,
      sampleInfo?: any,
      vncPort?: number,
      osProfile?: any,
      parentSessionId?: string | null,
      timeoutSec?: number,
      isManualStop?: boolean
    ) => {
      if (sseRef.current) {
        sseRef.current.close();
        sseRef.current = null;
      }

      rehydratedSessionIdRef.current = null;
      setEvents([]);
      setNetworkSinks([]);
      setKeyframes([]);
      setDroppedArtifacts([]);
      setSelectedPid(null);
      setCurrentSessionId(newSessionId);
      try {
        if (typeof window !== 'undefined') {
          sessionStorage.setItem('malvim_active_session_id', newSessionId);
        }
      } catch {}
      setIsLiveStreaming(newSessionId !== 'standby');
      setIsFinishModalOpen(false);
      setLiveVerdict(null);
      setTimeTravelTime(null);

      const manual = Boolean(isManualStop || (timeoutSec !== undefined && timeoutSec <= 0));
      const effectiveSec = manual ? -1 : (timeoutSec || 300);

      const normalizedSwitchOs = normalizeOsProfile(osProfile, undefined);
      setSession((prev) => ({
        ...prev,
        id: newSessionId,
        parent_session_id: parentSessionId !== undefined ? parentSessionId : null,
        sample: sampleInfo
          ? {
              name: sampleInfo.name || sampleInfo.target_url || prev.sample.name,
              sizeBytes: sampleInfo.size_bytes || sampleInfo.sizeBytes || 0,
              sha256: sampleInfo.hashes?.sha256 || sampleInfo.sha256 || '',
              md5: sampleInfo.hashes?.md5 || sampleInfo.md5 || '',
              mimeType: sampleInfo.mime_type || sampleInfo.mimeType || 'application/octet-stream',
              architecture: sampleInfo.architecture || normalizedSwitchOs || 'linux_alpine',
            }
          : prev.sample,
        status: 'interacting',
        isManualStop: manual,
        timeRemainingSec: effectiveSec,
        durationSec: effectiveSec,
        vncUrl: getAuthenticatedVncUrl(newSessionId),
        osProfile: normalizedSwitchOs || prev.osProfile || 'linux_alpine',
      }));

      triggerNotification(`Detonation initialized: ${newSessionId}`);
    },
    [triggerNotification]
  );

  // Rehydrate a historical session from the Threat Vault
  const rehydrateSession = useCallback(
    (vaultEntry: any) => {
      const bundle = vaultEntry.full_bundle || vaultEntry;
      const sessionId = vaultEntry.session_id || bundle.session_id || 'vault_session';

      if (sseRef.current) {
        sseRef.current.close();
        sseRef.current = null;
      }

      rehydratedSessionIdRef.current = sessionId;
      setIsLiveStreaming(false);
      setWsConnected(false);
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

      // Rehydrate dropped artifacts
      const rawArtifacts = Array.isArray(bundle.dropped_artifacts)
        ? bundle.dropped_artifacts
        : [];
      setDroppedArtifacts(rawArtifacts);

      // Rehydrate verdict
      if (bundle.verdict) {
        setLiveVerdict({
          verdict: bundle.verdict.verdict || vaultEntry.verdict_severity || 'SUSPICIOUS',
          score: bundle.verdict.score ?? vaultEntry.verdict_score ?? 50,
          confidence: bundle.verdict.confidence ?? vaultEntry.verdict_confidence ?? 1.0,
          detectedSignatures: bundle.verdict.detectedSignatures || vaultEntry.detected_signatures || [],
          mitreTechniques: bundle.verdict.mitreTechniques || vaultEntry.mitre_techniques || [],
          extractedConfigs: bundle.verdict.extractedConfigs,
          score_breakdown: bundle.verdict.score_breakdown || [],
          blind_spots: bundle.verdict.blind_spots || [],
          capa: bundle.verdict.capa,
          evasionScorecard: bundle.verdict.evasionScorecard,
        });
      }

      const rehydratedOs = normalizeOsProfile(vaultEntry.os_profile ?? bundle?.os_profile, 'linux_alpine');
      // Populate session info
      setSession({
        id: sessionId,
        sample: {
          name: vaultEntry.sample_name || bundle.sample_name || 'sample.bin',
          sizeBytes: vaultEntry.sample_size || bundle.sample_size || 0,
          sha256: vaultEntry.sample_sha256 || bundle.sample_sha256 || '',
          md5: vaultEntry.sample_md5 || bundle.sample_md5 || '',
          mimeType: 'application/octet-stream',
          architecture: rehydratedOs || 'linux_alpine',
        },
        status: 'completed',
        durationSec: 120,
        timeRemainingSec: 0,
        isAirGapped: true,
        kvmAccelerated: true,
        vncUrl: '',
        eventsWsUrl: '',
        startedAt: vaultEntry.created_at_iso || new Date().toISOString(),
        osProfile: rehydratedOs || 'linux_alpine',
        parent_session_id: vaultEntry.parent_session_id || bundle?.parent_session_id || null,
        fork_metadata: vaultEntry.fork_metadata || bundle?.fork_metadata || null,
      });

      const maxT = rawEvs.reduce((max, ev) => Math.max(max, ev.relative_sec), 0);
      setTimeTravelTime(maxT > 0 ? maxT : 120);
      setSelectedPid(null);
      triggerNotification(`Rehydrated detonation ${sessionId} from Threat Vault`);
    },
    [triggerNotification]
  );

  // Extend countdown
  const extendTime = useCallback((seconds: number = 60) => {
    if (currentSessionId !== 'standby') {
      fetch(`/api/v1/sessions/${currentSessionId}/extend`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ seconds }),
      }).catch(() => {});
    }
    setSession((prev) => {
      if (prev.isManualStop || prev.timeRemainingSec <= 0) {
        return prev;
      }
      const nextRemaining = prev.timeRemainingSec + seconds;
      const nextDuration = prev.durationSec + seconds;
      triggerNotification(`+${seconds}s added to analysis session`);
      return {
        ...prev,
        timeRemainingSec: nextRemaining,
        durationSec: nextDuration,
        status: prev.status === 'terminating' ? 'interacting' : prev.status,
      };
    });
  }, [currentSessionId, triggerNotification]);

  // Switch session to manual stop mode (infinite duration)
  const switchToManualStop = useCallback(async () => {
    if (currentSessionId !== 'standby') {
      try {
        await fetch(`/api/v1/sessions/${currentSessionId}/control`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action: 'manual_stop' }),
        });
      } catch {
        // ignore
      }
    }
    setSession((prev) => ({
      ...prev,
      isManualStop: true,
      timeRemainingSec: -1,
      durationSec: -1,
    }));
    triggerNotification('Switched to Manual Stop Mode (∞ Infinite)');
  }, [currentSessionId, triggerNotification]);

  // Terminate session
  const terminateSession = useCallback(() => {
    setSession((prev) => ({
      ...prev,
      status: 'terminating',
      timeRemainingSec: 0,
    }));
    triggerNotification('Session terminating. Archiving to Threat Vault...');

    if (currentSessionId !== 'standby') {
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
              score_breakdown: v.score_breakdown || [],
              blind_spots: v.blind_spots || [],
              capa: v.capa,
              evasionScorecard: v.evasionScorecard,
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

  // Emergency Panic Kill (<10ms SIGKILL)
  const panicSession = useCallback(() => {
    setSession((prev) => ({
      ...prev,
      status: 'terminating',
      timeRemainingSec: 0,
    }));
    triggerNotification('EMERGENCY PANIC KILL: VM forcefully terminated.');

    if (currentSessionId !== 'standby') {
      fetch(`/api/v1/sessions/${currentSessionId}/panic`, { method: 'POST' }).catch(() => {});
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
              score_breakdown: v.score_breakdown || [],
              blind_spots: v.blind_spots || [],
              capa: v.capa,
              evasionScorecard: v.evasionScorecard,
            });
          }
        })
        .catch(() => {});
    }

    setTimeout(() => {
      setSession((prev) => ({ ...prev, status: 'completed' }));
      setIsFinishModalOpen(true);
    }, 400);
  }, [currentSessionId, triggerNotification]);

  // Reset or restart
  const restartScenario = useCallback(() => {
    rehydratedSessionIdRef.current = null;
    setIsLiveStreaming(false);
    setWsConnected(false);
    setEvents([]);
    setNetworkSinks([]);
    setKeyframes([]);
    setDroppedArtifacts([]);
    setSelectedPid(null);
    setTimeTravelTime(null);
    setLiveVerdict(null);
    setSession({
      ...STANDBY_SESSION,
      id: 'standby',
      status: 'standby',
    });
    setCurrentSessionId('standby');
    triggerNotification('Session reset to hypervisor standby');
  }, [triggerNotification]);

  const loadSession = useCallback(
    (targetSessionId: string) => {
      if (!targetSessionId || targetSessionId === 'standby' || targetSessionId === currentSessionId) {
        return;
      }
      rehydratedSessionIdRef.current = null;
      setIsLiveStreaming(false);
      setWsConnected(false);
      setCurrentSessionId(targetSessionId);
    },
    [currentSessionId]
  );

  const updateSessionSample = useCallback((sampleMeta: any) => {
    setSession((prev) => ({
      ...prev,
      sample: {
        ...prev.sample,
        name: sampleMeta?.name || prev.sample.name,
        sizeBytes: sampleMeta?.size_bytes ?? prev.sample.sizeBytes,
        md5: sampleMeta?.hashes?.md5 || prev.sample.md5,
        sha256: sampleMeta?.hashes?.sha256 || prev.sample.sha256,
        mimeType: sampleMeta?.mime_type || prev.sample.mimeType,
        architecture: sampleMeta?.architecture || prev.sample.architecture,
      },
    }));
  }, []);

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

  // Computed process tree built strictly from genuine events
  const processTree = useMemo<ProcessNode[]>(() => {
    return buildLiveProcessTree(timeTravelEvents);
  }, [timeTravelEvents]);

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
    return CLEAN_BASELINE_VERDICT;
  }, [liveVerdict]);

  return {
    session,
    events: timeTravelEvents,
    rawEvents: events,
    filteredEvents,
    networkSinks: timeTravelNetworkSinks,
    rawNetworkSinks: networkSinks,
    droppedArtifacts,
    processTree,
    selectedPid,
    setSelectedPid,
    selectedCategory,
    setSelectedCategory,
    searchQuery,
    setSearchQuery,
    isLiveStreaming,
    setIsLiveStreaming,
    wsConnected,
    verdict,
    showNotification,
    extendTime,
    switchToManualStop,
    terminateSession,
    panicSession,
    restartScenario,
    switchSession,
    rehydrateSession,
    loadSession,
    updateSessionSample,
    isFinishModalOpen,
    setIsFinishModalOpen,
    timeTravelTime,
    setTimeTravelTime,
    effectiveTime,
    liveElapsedSec,
    keyframes,
  };
}
