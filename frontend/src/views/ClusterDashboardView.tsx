import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { getAuthState, openAuthUnlockModal } from '../utils/authClient';
import {
  Server,
  Cpu,
  Radio,
  Key,
  ShieldCheck,
  RefreshCw,
  Plus,
  Trash2,
  Copy,
  Check,
  AlertTriangle,
  Play,
  Pause,
  Layers,
  Clock,
  Sparkles,
  Zap,
  Search,
  Filter,
  ExternalLink,
  Target,
} from 'lucide-react';

interface PreWarmedSlot {
  profile: string;
  target_capacity: number;
  warm_ready: number;
  detonating: number;
  rebuilding: number;
  total_slots: number;
  is_healthy: boolean;
  live_active?: number;
  image_installed?: boolean;
  uses_usermode_multiarch?: boolean;
  live_pids?: number[];
}

interface ClusterStatusData {
  cluster_id: string;
  status: string;
  active_workers: number;
  active_sessions?: number;
  max_workers: number;
  queue_depths: {
    high: number;
    normal: number;
    batch: number;
    total_queued: number;
  };
  prewarmed_pools: PreWarmedSlot[];
  pool_telemetry: {
    total_slots: number;
    warm_ready: number;
    detonating: number;
    live_active_sessions?: number;
    pool_utilization_pct: number;
    avg_time_to_detonation_ms: number | null;
  };
  harvester: {
    is_active: boolean;
    use_mock_feed?: boolean;
    feed_mode?: 'live' | 'mock' | 'offline';
    last_error?: string | null;
    last_poll_at?: string | null;
    daily_limit: number;
    samples_harvested_today: number;
    duplicates_skipped: number;
    feed_config: Record<string, boolean>;
  };
}

interface ClusterTaskItem {
  task_id: string;
  tenant_id: string;
  sample_hash: string;
  filename: string;
  profile: string;
  priority: string;
  status: string;
  created_at: number;
  timeout_sec: number;
  assigned_worker_id?: string | null;
  session_id?: string | null;
  error?: string | null;
}

interface HarvestedSampleItem {
  sample_sha256: string;
  sample_name: string;
  file_type: string;
  source_feed: string;
  first_seen: string;
  tags: string[];
  download_url: string;
  triage_profile: string;
  status: string;
  task_id?: string;
}

interface ApiKeyItem {
  key_id: string;
  key_prefix: string;
  tenant_id: string;
  role: string;
  name: string;
  rate_limit_per_min: number;
  created_at: number;
  revoked: boolean;
}

interface AuditLogItem {
  log_id: string;
  tenant_id: string;
  actor_id: string;
  actor_type: string;
  action: string;
  resource_type: string;
  resource_id: string;
  ip_address: string;
  timestamp: number;
  details: Record<string, any>;
}

export const ClusterDashboardView: React.FC = () => {
  const navigate = useNavigate();
  const [clusterData, setClusterData] = useState<ClusterStatusData | null>(null);
  const [clusterTasks, setClusterTasks] = useState<ClusterTaskItem[]>([]);
  const [harvestedSamples, setHarvestedSamples] = useState<HarvestedSampleItem[]>([]);
  const [apiKeys, setApiKeys] = useState<ApiKeyItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isPollingHarvester, setIsPollingHarvester] = useState<boolean>(false);
  const [keysLocked, setKeysLocked] = useState<boolean>(() => getAuthState().role !== 'admin');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  // Task Filter State
  const [taskPriorityFilter, setTaskPriorityFilter] = useState<'all' | 'high' | 'normal' | 'batch'>('all');
  const [taskStatusFilter, setTaskStatusFilter] = useState<'all' | 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'>('all');
  const [taskSearch, setTaskSearch] = useState<string>('');

  // Harvester Filter State
  const [harvesterFeedFilter, setHarvesterFeedFilter] = useState<'all' | 'malwarebazaar' | 'threatfox'>('all');
  const [harvesterSearch, setHarvesterSearch] = useState<string>('');

  // Enqueue Task Modal State
  const [showEnqueueModal, setShowEnqueueModal] = useState<boolean>(false);
  const [enqueueHash, setEnqueueHash] = useState<string>('7093010129cb020c5cb7d2943bc0cf425872eb74366dd579b51247042fbe90e1');
  const [enqueueFilename, setEnqueueFilename] = useState<string>('crypto_miner_sim.sh');
  const [enqueueProfile, setEnqueueProfile] = useState<string>('linux_alpine');
  const [enqueuePriority, setEnqueuePriority] = useState<'high' | 'normal' | 'batch'>('normal');
  const [enqueueTimeout, setEnqueueTimeout] = useState<number>(120);
  const [enqueueFile, setEnqueueFile] = useState<File | null>(null);
  const [enqueueSubmitting, setEnqueueSubmitting] = useState<boolean>(false);
  const [cancellingTaskId, setCancellingTaskId] = useState<string | null>(null);
  const [dispatchingTaskId, setDispatchingTaskId] = useState<string | null>(null);

  // API Key Modal State
  const [showCreateKeyModal, setShowCreateKeyModal] = useState<boolean>(false);
  const [newKeyName, setNewKeyName] = useState<string>('Analyst Production Key');
  const [newKeyRole, setNewKeyRole] = useState<'admin' | 'analyst' | 'auditor'>('analyst');
  const [newKeyRateLimit, setNewKeyRateLimit] = useState<number>(60);
  const [generatedRawToken, setGeneratedRawToken] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => {
      setToastMessage((prev) => (prev === msg ? null : prev));
    }, 3200);
  };

  const fetchDashboardData = useCallback(async () => {
    setIsLoading(true);
    try {
      const auth = getAuthState();
      const canReadKeys = auth.isAuthenticated && auth.role === 'admin';
      const [clusterRes, tasksRes, harvRes, auditRes, keysRes] = await Promise.all([
        fetch('/api/v1/cluster/status'),
        fetch('/api/v1/cluster/tasks?limit=50'),
        fetch('/api/v1/cluster/harvester/status'),
        canReadKeys ? fetch('/api/v1/cluster/audit?limit=25') : Promise.resolve(null),
        canReadKeys ? fetch('/api/v1/cluster/keys') : Promise.resolve(null),
      ]);

      if (clusterRes.ok) {
        setClusterData(await clusterRes.json());
      }
      if (tasksRes.ok) {
        setClusterTasks(await tasksRes.json());
      }
      if (harvRes.ok) {
        const hData = await harvRes.json();
        setHarvestedSamples(hData.recent_samples || []);
      }
      if (keysRes) {
        if (keysRes.ok) {
          setApiKeys(await keysRes.json());
          setKeysLocked(false);
        } else if (keysRes.status === 401 || keysRes.status === 403) {
          setKeysLocked(true);
        }
      } else {
        setKeysLocked(true);
        setApiKeys([]);
      }
      if (auditRes && auditRes.ok) {
        setAuditLogs(await auditRes.json());
      } else if (!canReadKeys) {
        setAuditLogs([]);
      }
    } catch (err) {
      console.error('Failed fetching cluster telemetry:', err);
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchDashboardData();
    const interval = setInterval(fetchDashboardData, 5000);
    const onAuthUpdated = () => {
      fetchDashboardData();
    };
    window.addEventListener('openware:auth-updated', onAuthUpdated);
    return () => {
      clearInterval(interval);
      window.removeEventListener('openware:auth-updated', onAuthUpdated);
    };
  }, [fetchDashboardData]);

  const handleEnqueueTask = async (e: React.FormEvent) => {
    e.preventDefault();
    setEnqueueSubmitting(true);
    try {
      let res: Response;
      if (enqueueFile) {
        const form = new FormData();
        form.append('file', enqueueFile);
        form.append('profile', enqueueProfile);
        form.append('priority', enqueuePriority);
        form.append('timeout_sec', String(Number(enqueueTimeout) || 120));
        form.append('auto_dispatch', 'true');
        res = await fetch('/api/v1/cluster/tasks/upload', {
          method: 'POST',
          body: form,
        });
      } else {
        res = await fetch('/api/v1/cluster/tasks', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            sample_hash: enqueueHash.trim(),
            filename: enqueueFilename.trim() || 'sample.bin',
            profile: enqueueProfile,
            priority: enqueuePriority,
            timeout_sec: Number(enqueueTimeout) || 120,
          }),
        });
      }

      if (res.ok) {
        const data = await res.json();
        setShowEnqueueModal(false);
        setEnqueueFile(null);
        showToast(`Task ${data.task_id} queued in ${data.priority.toUpperCase()} lane!`);
        await fetchDashboardData();
      }
    } catch (err) {
      console.error('Failed enqueuing task:', err);
    } finally {
      setEnqueueSubmitting(false);
    }
  };

  const handleDispatchTask = async (taskId: string) => {
    setDispatchingTaskId(taskId);
    try {
      const res = await fetch(`/api/v1/cluster/tasks/${taskId}/dispatch`, { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        showToast(
          data.session_id
            ? `Task ${taskId} dispatched -> ${data.session_id}`
            : `Task ${taskId}: ${data.status || 'updated'}`
        );
        await fetchDashboardData();
      }
    } catch (err) {
      console.error('Failed dispatching task:', err);
    } finally {
      setDispatchingTaskId(null);
    }
  };

  const handleCancelTask = async (taskId: string) => {
    setCancellingTaskId(taskId);
    try {
      const res = await fetch(`/api/v1/cluster/tasks/${taskId}`, { method: 'DELETE' });
      if (res.ok) {
        showToast(`Task ${taskId} cancelled.`);
        await fetchDashboardData();
      }
    } catch (err) {
      console.error('Failed cancelling task:', err);
    } finally {
      setCancellingTaskId(null);
    }
  };

  const handleToggleHarvester = async () => {
    if (!clusterData) return;
    const nextState = !clusterData.harvester.is_active;
    try {
      const res = await fetch('/api/v1/cluster/harvester/toggle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: nextState }),
      });
      if (res.ok) {
        showToast(nextState ? 'Resumed autonomous OSINT threat crawler' : 'Paused threat crawler');
        fetchDashboardData();
      }
    } catch (err) {
      console.error('Failed toggling threat harvester:', err);
    }
  };

  const handleTriggerHarvesterPoll = async () => {
    setIsPollingHarvester(true);
    try {
      const res = await fetch('/api/v1/cluster/harvester/poll', { method: 'POST' });
      if (res.ok) {
        showToast('Autonomous OSINT crawl triggered across feeds');
        await fetchDashboardData();
      }
    } catch (err) {
      console.error('Failed triggering harvester poll:', err);
    } finally {
      setIsPollingHarvester(false);
    }
  };

  const handleCreateApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/v1/cluster/keys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: newKeyName,
          role: newKeyRole,
          rate_limit_per_min: newKeyRateLimit,
          tenant_id: 'default',
        }),
      });
      if (res.ok) {
        const data = await res.json();
        setGeneratedRawToken(data.raw_token);
        showToast(`Created API key: ${newKeyName}`);
        fetchDashboardData();
      }
    } catch (err) {
      console.error('Failed creating API key:', err);
    }
  };

  const handleRevokeKey = async (keyId: string) => {
    if (!confirm(`Are you sure you want to permanently revoke API key ${keyId}?`)) return;
    try {
      const res = await fetch(`/api/v1/cluster/keys/${keyId}`, { method: 'DELETE' });
      if (res.ok) {
        showToast(`Revoked API key: ${keyId}`);
        fetchDashboardData();
      }
    } catch (err) {
      console.error('Failed revoking API key:', err);
    }
  };

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(id);
    showToast('Copied to clipboard');
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const prewarmedPools = clusterData?.prewarmed_pools || [
    { profile: 'linux_alpine', target_capacity: 2, warm_ready: 2, detonating: 0, rebuilding: 0, total_slots: 2, is_healthy: true, live_active: 0, image_installed: true },
    { profile: 'linux_ubuntu', target_capacity: 1, warm_ready: 1, detonating: 0, rebuilding: 0, total_slots: 1, is_healthy: true, live_active: 0, image_installed: true },
    { profile: 'windows_10', target_capacity: 1, warm_ready: 1, detonating: 0, rebuilding: 0, total_slots: 1, is_healthy: true, live_active: 0, image_installed: false },
    { profile: 'linux_mips', target_capacity: 1, warm_ready: 1, detonating: 0, rebuilding: 0, total_slots: 1, is_healthy: true, live_active: 0, image_installed: false },
    { profile: 'linux_arm64', target_capacity: 1, warm_ready: 1, detonating: 0, rebuilding: 0, total_slots: 1, is_healthy: true, live_active: 0, image_installed: false },
  ];

  const queues = clusterData?.queue_depths || { high: 0, normal: 0, batch: 0, total_queued: 0 };
  const harvesterActive = clusterData?.harvester?.is_active ?? true;

  // Filtered Tasks
  const filteredTasks = useMemo(() => {
    return clusterTasks.filter((t) => {
      if (taskPriorityFilter !== 'all' && t.priority !== taskPriorityFilter) return false;
      if (taskStatusFilter !== 'all' && t.status !== taskStatusFilter) return false;
      if (taskSearch.trim()) {
        const q = taskSearch.toLowerCase();
        return (
          t.task_id.toLowerCase().includes(q) ||
          t.filename.toLowerCase().includes(q) ||
          t.sample_hash.toLowerCase().includes(q) ||
          t.profile.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [clusterTasks, taskPriorityFilter, taskStatusFilter, taskSearch]);

  // Filtered Harvested Samples
  const filteredSamples = useMemo(() => {
    return harvestedSamples.filter((s) => {
      if (harvesterFeedFilter !== 'all' && s.source_feed.toLowerCase() !== harvesterFeedFilter) return false;
      if (harvesterSearch.trim()) {
        const q = harvesterSearch.toLowerCase();
        return (
          s.sample_name.toLowerCase().includes(q) ||
          s.sample_sha256.toLowerCase().includes(q) ||
          s.triage_profile.toLowerCase().includes(q) ||
          s.tags.some((tag) => tag.toLowerCase().includes(q))
        );
      }
      return true;
    });
  }, [harvestedSamples, harvesterFeedFilter, harvesterSearch]);

  return (
    <div className="flex-1 flex flex-col h-screen overflow-y-auto bg-[#030712] text-slate-100 select-none font-sans">
      {/* Top Header Bar */}
      <header className="h-14 bg-slate-950/80 border-b border-cyan-500/20 px-5 flex items-center justify-between flex-shrink-0 z-20 backdrop-blur-md sticky top-0">
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-lg bg-cyan-950/60 border border-cyan-500/30 flex items-center justify-center text-cyan-400 shadow-sm shadow-cyan-950/50">
            <Server className="w-4 h-4" />
          </div>
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-sm font-bold font-mono tracking-wider text-white uppercase">
                SCALED CLUSTER ORCHESTRATION &amp; THREAT HARVESTER
              </h1>
              <span id="cluster-status-badge" className="flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 font-mono text-[10px] font-bold">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                CLUSTER HEALTHY
              </span>
            </div>
            <p className="text-[11px] text-slate-400 font-mono mt-0.5">
              Multi-tenant priority queues · Sub-500ms pre-warmed microVMs · 24/7 OSINT crawler &amp; RBAC
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5 font-mono text-xs">
          <button
            onClick={fetchDashboardData}
            disabled={isLoading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-300 hover:text-white transition-colors cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
      </header>

      {/* Main Content Body */}
      <div className="p-6 space-y-6">
        {/* Section 1: Pre-Warmed MicroVM Pools & Priority Queue Lanes */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {/* MicroVM Pool Capacity & Live Activity Card */}
          <div className="lg:col-span-2 p-4 rounded-2xl bg-slate-950/70 border border-slate-800/80 flex flex-col space-y-3 shadow-lg">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-200 uppercase">
                <Cpu className="w-4 h-4 text-cyan-400" />
                <span>MicroVM Execution Pools &amp; Configured Capacity</span>
              </div>
              <div className="flex items-center gap-2">
                <span
                  id="cluster-active-sessions-badge"
                  className={`text-[11px] font-mono px-2.5 py-0.5 rounded-full border ${
                    (clusterData?.active_sessions ?? 0) > 0
                      ? 'text-emerald-300 bg-emerald-500/15 border-emerald-500/40 font-bold'
                      : 'text-slate-300 bg-slate-900 border-slate-700'
                  }`}
                >
                  Active Sessions: {clusterData?.active_sessions ?? 0}
                </span>
                <span
                  id="cluster-avg-spawn-badge"
                  className="text-[11px] font-mono text-cyan-300 bg-cyan-500/10 border border-cyan-500/30 px-2 py-0.5 rounded-full"
                >
                  {typeof clusterData?.pool_telemetry?.avg_time_to_detonation_ms === 'number'
                    ? `Avg Spawn: ${clusterData.pool_telemetry.avg_time_to_detonation_ms.toFixed(1)} ms`
                    : 'Pool Idle (Unmeasured)'}
                </span>
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2.5">
              {prewarmedPools.map((slot) => {
                const isWin = slot.profile.includes('win');
                const isMips = slot.profile.includes('mips');
                const isArm = slot.profile.includes('arm');
                const isUbuntu = slot.profile.includes('ubuntu');
                const icon = isWin ? '🪟' : isUbuntu ? '🟠' : isMips ? '📡' : isArm ? '📱' : '🏔️';
                const liveActive = slot.live_active ?? slot.detonating ?? 0;
                const imageInstalled = slot.image_installed !== false;

                return (
                  <div
                    key={slot.profile}
                    className="p-3 rounded-xl bg-slate-900/60 border border-slate-800/80 flex flex-col justify-between hover:border-cyan-500/40 transition-all shadow-sm"
                  >
                    <div className="flex items-center justify-between mb-1">
                      <span className="text-xs font-mono font-bold text-slate-200 flex items-center gap-1.5 truncate">
                        <span>{icon}</span>
                        <span className="truncate">{slot.profile.replace('linux_', '')}</span>
                      </span>
                      <span
                        className={`w-2 h-2 rounded-full ${
                          liveActive > 0
                            ? 'bg-emerald-400 shadow-sm shadow-emerald-400 animate-pulse'
                            : imageInstalled
                            ? 'bg-cyan-400/70'
                            : 'bg-slate-600'
                        }`}
                        title={
                          liveActive > 0
                            ? `${liveActive} active running VM(s)`
                            : imageInstalled
                            ? 'Base image installed — Standby Ready'
                            : 'Base image not installed'
                        }
                      />
                    </div>
                    <div className="mt-2 flex items-baseline justify-between font-mono">
                      <span className={`text-xl font-bold ${liveActive > 0 ? 'text-emerald-300' : 'text-cyan-300'}`}>
                        {liveActive}
                      </span>
                      <span className="text-[10px] text-slate-500">/ {slot.target_capacity} cap</span>
                    </div>
                    <div className="text-[10px] font-sans mt-0.5">
                      {liveActive > 0 ? (
                        <span className="text-emerald-400 font-semibold">{liveActive} active running</span>
                      ) : imageInstalled ? (
                        <span className="text-slate-400">Standby Ready</span>
                      ) : (
                        <span className="text-amber-400/80">Configured Pool</span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Priority Queue Lanes Card */}
          <div className="p-4 rounded-2xl bg-slate-950/70 border border-slate-800/80 flex flex-col justify-between space-y-3 shadow-lg">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-200 uppercase min-w-0">
                <Layers className="w-4 h-4 text-purple-400 shrink-0" />
                <span>Priority Queue Lanes</span>
              </div>
              <span className="text-[11px] font-mono text-purple-400 bg-purple-500/10 border border-purple-500/30 px-2 py-0.5 rounded-full whitespace-nowrap shrink-0">
                {clusterData?.active_workers || 0} / {clusterData?.max_workers || 4} Workers
              </span>
            </div>

            <div className="space-y-2 font-mono text-xs">
              <div className="p-2.5 rounded-xl bg-slate-900/80 border border-slate-800 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="w-2 h-2 rounded-full bg-rose-500" />
                  <span className="text-slate-300 font-bold">HIGH</span>
                  <span className="text-[10px] text-slate-500 font-sans">Interactive Cockpit</span>
                </div>
                <span className="text-sm font-bold text-rose-400">{queues.high}</span>
              </div>

              <div className="p-2.5 rounded-xl bg-slate-900/80 border border-slate-800 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="w-2 h-2 rounded-full bg-cyan-400" />
                  <span className="text-slate-300 font-bold">NORMAL</span>
                  <span className="text-[10px] text-slate-500 font-sans">API Submissions</span>
                </div>
                <span className="text-sm font-bold text-cyan-400">{queues.normal}</span>
              </div>

              <div className="p-2.5 rounded-xl bg-slate-900/80 border border-slate-800 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="w-2 h-2 rounded-full bg-purple-400" />
                  <span className="text-slate-300 font-bold">BATCH</span>
                  <span className="text-[10px] text-slate-500 font-sans">Threat Harvester</span>
                </div>
                <span className="text-sm font-bold text-purple-400">{queues.batch}</span>
              </div>
            </div>
          </div>
        </div>

        {/* Section 2: Active & Enqueued Cluster Tasks */}
        <div className="p-4 rounded-2xl bg-slate-950/70 border border-slate-800/80 space-y-3 shadow-lg">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="p-1.5 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-400">
                <Layers className="w-4 h-4" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-xs font-bold font-mono text-slate-200 uppercase">
                    Active &amp; Enqueued Cluster Tasks
                  </span>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded-full font-bold bg-cyan-500/15 text-cyan-400 border border-cyan-500/30">
                    {filteredTasks.length} / {clusterTasks.length} Tasks
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 font-sans">
                  Real-time multi-lane priority task scheduler dispatching to worker microVM slots
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                id="btn-enqueue-task"
                onClick={() => setShowEnqueueModal(true)}
                className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 active:scale-95 border border-cyan-500/50 text-cyan-300 text-xs font-mono font-bold transition-all cursor-pointer shadow-sm shadow-cyan-950/40"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Enqueue Task</span>
              </button>
            </div>
          </div>

          {/* Filter Bar for Tasks */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/60 font-mono text-xs">
            <div className="flex items-center gap-2">
              {/* Priority Filter */}
              <div className="flex items-center gap-1 bg-slate-900 p-0.5 rounded-xl border border-slate-800">
                {(['all', 'high', 'normal', 'batch'] as const).map((pr) => (
                  <button
                    key={pr}
                    type="button"
                    onClick={() => setTaskPriorityFilter(pr)}
                    className={`px-2.5 py-0.5 rounded-lg text-[10.5px] cursor-pointer transition-colors uppercase ${
                      taskPriorityFilter === pr
                        ? 'bg-cyan-600 text-white font-bold'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {pr}
                  </button>
                ))}
              </div>

              {/* Status Filter */}
              <div className="flex items-center gap-1 bg-slate-900 p-0.5 rounded-xl border border-slate-800">
                {(['all', 'queued', 'running', 'completed', 'failed', 'cancelled'] as const).map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setTaskStatusFilter(st)}
                    className={`px-2.5 py-0.5 rounded-lg text-[10.5px] cursor-pointer transition-colors uppercase ${
                      taskStatusFilter === st
                        ? 'bg-cyan-600 text-white font-bold'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>
            </div>

            {/* Task Search Input */}
            <div className="relative min-w-[240px]">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                placeholder="Search tasks..."
                value={taskSearch}
                onChange={(e) => setTaskSearch(e.target.value)}
                className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-2.5 py-1 text-xs text-white font-mono focus:border-cyan-500/50 outline-none placeholder:text-slate-500"
              />
            </div>
          </div>

          {/* Task Table */}
          <div className="border border-slate-800 rounded-xl overflow-hidden bg-slate-900/40">
            <table className="w-full text-left text-xs font-mono border-collapse">
              <thead>
                <tr className="bg-slate-900/90 border-b border-slate-800 text-slate-400 text-[11px]">
                  <th className="py-2.5 px-3">TASK ID</th>
                  <th className="py-2.5 px-3">SAMPLE / FILE</th>
                  <th className="py-2.5 px-3">PRIORITY</th>
                  <th className="py-2.5 px-3">TARGET PROFILE</th>
                  <th className="py-2.5 px-3">STATUS</th>
                  <th className="py-2.5 px-3">SUBMITTED</th>
                  <th className="py-2.5 px-3 text-right">ACTION</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-[11px]">
                {filteredTasks.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-6 text-center text-slate-500 italic font-sans">
                      {taskSearch || taskPriorityFilter !== 'all' || taskStatusFilter !== 'all'
                        ? 'No tasks match current filter criteria.'
                        : 'No active or queued tasks. Click "Enqueue Task" above to dispatch a sample.'}
                    </td>
                  </tr>
                ) : (
                  filteredTasks.map((task) => (
                    <tr key={task.task_id} className="hover:bg-slate-900/60 transition-colors">
                      <td className="py-2.5 px-3 whitespace-nowrap text-cyan-400 font-bold">
                        <code>{task.task_id}</code>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="font-bold text-white">{task.filename}</div>
                        <div className="text-[10px] text-slate-400">
                          {task.sample_hash ? `${task.sample_hash.slice(0, 16)}...` : 'N/A'}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                            task.priority === 'high'
                              ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                              : task.priority === 'normal'
                              ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30'
                              : 'bg-purple-500/15 text-purple-300 border-purple-500/30'
                          }`}
                        >
                          {task.priority.toUpperCase()}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap text-amber-400 font-bold">
                        {task.profile}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span
                          title={task.error || undefined}
                          className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                            task.status === 'running'
                              ? 'bg-amber-500/15 text-amber-300 border-amber-500/30 animate-pulse'
                              : task.status === 'completed'
                              ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
                              : task.status === 'failed'
                              ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                              : task.status === 'cancelled'
                              ? 'bg-slate-800 text-slate-400 border-slate-700'
                              : 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30'
                          }`}
                        >
                          {task.status.toUpperCase()}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap text-slate-400">
                        {task.created_at ? new Date(task.created_at * 1000).toLocaleTimeString() : 'Just now'}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap text-right">
                        {task.status === 'queued' ? (
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              type="button"
                              onClick={() => handleDispatchTask(task.task_id)}
                              disabled={dispatchingTaskId === task.task_id}
                              className="px-2.5 py-1 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-300 text-[10px] font-bold transition-colors disabled:opacity-50 cursor-pointer"
                            >
                              {dispatchingTaskId === task.task_id ? 'Running...' : 'Dispatch'}
                            </button>
                            <button
                              type="button"
                              onClick={() => handleCancelTask(task.task_id)}
                              disabled={cancellingTaskId === task.task_id}
                              className="px-2.5 py-1 rounded-lg bg-rose-950/40 hover:bg-rose-900/60 border border-rose-500/40 text-rose-300 text-[10px] font-bold transition-colors disabled:opacity-50 cursor-pointer"
                            >
                              {cancellingTaskId === task.task_id ? 'Cancelling...' : 'Cancel'}
                            </button>
                          </div>
                        ) : task.session_id ? (
                          <button
                            type="button"
                            onClick={() => navigate(`/sandbox?session=${task.session_id}`)}
                            className="px-2.5 py-1 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-300 text-[10px] font-bold cursor-pointer"
                          >
                            Cockpit ➔
                          </button>
                        ) : (
                          <span className="text-[10px] text-rose-300/80" title={task.error || undefined}>
                            {task.error ? 'Error' : '—'}
                          </span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Section 3: Autonomous 24/7 Threat Harvester Control Panel */}
        <div className="p-4 rounded-2xl bg-slate-950/70 border border-slate-800/80 space-y-4 shadow-lg">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="p-1.5 rounded-lg bg-purple-500/15 border border-purple-500/30 text-purple-400">
                <Radio className="w-4 h-4" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-xs font-bold font-mono text-slate-200 uppercase">
                    Autonomous Threat Harvester (MalwareBazaar &amp; ThreatFox)
                  </span>
                  <span
                    id="harvester-status-badge"
                    className={`text-[10px] font-mono px-2 py-0.5 rounded-full font-bold ${
                      harvesterActive
                        ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                        : 'bg-amber-500/15 text-amber-400 border border-amber-500/30'
                    }`}
                  >
                    {harvesterActive ? '● CRAWLER ACTIVE' : '○ PAUSED'}
                  </span>
                  <span
                    id="harvester-mode-badge"
                    className={`text-[10px] font-mono px-2 py-0.5 rounded-full font-bold uppercase ${
                      clusterData?.harvester?.feed_mode === 'live'
                        ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                        : clusterData?.harvester?.feed_mode === 'mock'
                        ? 'bg-purple-500/15 text-purple-300 border border-purple-500/30'
                        : 'bg-slate-800 text-slate-300 border border-slate-700'
                    }`}
                  >
                    {clusterData?.harvester?.feed_mode === 'live'
                      ? 'LIVE OSINT FEED'
                      : clusterData?.harvester?.feed_mode === 'mock'
                      ? 'MOCK FIXTURES'
                      : 'OFFLINE / LIVE ON POLL'}
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 font-sans">
                  Continuous OSINT malware scraping with automated deduplication &amp; preflight triage profile routing
                </p>
                {clusterData?.harvester?.last_error && (
                  <p id="harvester-last-error" className="text-[11px] text-amber-300 font-mono mt-1">
                    Feed status: {clusterData.harvester.last_error}
                  </p>
                )}
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleToggleHarvester}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono font-bold transition-all cursor-pointer ${
                  harvesterActive
                    ? 'bg-amber-950/40 text-amber-300 border border-amber-500/50 hover:bg-amber-900/40'
                    : 'bg-emerald-950/40 text-emerald-300 border border-emerald-500/50 hover:bg-emerald-900/40'
                }`}
              >
                {harvesterActive ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                <span>{harvesterActive ? 'Pause Crawler' : 'Resume Crawler'}</span>
              </button>

              <button
                type="button"
                id="btn-trigger-crawl"
                onClick={handleTriggerHarvesterPoll}
                disabled={isPollingHarvester}
                className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-purple-600/20 hover:bg-purple-600/30 active:scale-95 border border-purple-500/50 text-purple-200 text-xs font-mono font-bold transition-all cursor-pointer shadow-sm shadow-purple-950/40"
              >
                <Zap className={`w-3.5 h-3.5 ${isPollingHarvester ? 'animate-spin' : ''}`} />
                <span>Trigger OSINT Crawl ⚡</span>
              </button>
            </div>
          </div>

          {/* Harvester Search & Feed Filters */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/60 font-mono text-xs">
            <div className="flex items-center gap-1 bg-slate-900 p-0.5 rounded-xl border border-slate-800">
              {(['all', 'malwarebazaar', 'threatfox'] as const).map((feed) => (
                <button
                  key={feed}
                  type="button"
                  onClick={() => setHarvesterFeedFilter(feed)}
                  className={`px-2.5 py-0.5 rounded-lg text-[10.5px] cursor-pointer transition-colors uppercase ${
                    harvesterFeedFilter === feed
                      ? 'bg-purple-600 text-white font-bold'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {feed}
                </button>
              ))}
            </div>

            <div className="relative min-w-[240px]">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                placeholder="Search harvested samples..."
                value={harvesterSearch}
                onChange={(e) => setHarvesterSearch(e.target.value)}
                className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-2.5 py-1 text-xs text-white font-mono focus:border-purple-500/50 outline-none placeholder:text-slate-500"
              />
            </div>
          </div>

          {/* Live Stream Table of Harvested Samples */}
          <div className="border border-slate-800 rounded-xl overflow-hidden bg-slate-900/40">
            <table className="w-full text-left text-xs font-mono border-collapse">
              <thead>
                <tr className="bg-slate-900/90 border-b border-slate-800 text-slate-400 text-[11px]">
                  <th className="py-2.5 px-3">SOURCE FEED</th>
                  <th className="py-2.5 px-3">SAMPLE NAME</th>
                  <th className="py-2.5 px-3">SHA-256 DIGEST</th>
                  <th className="py-2.5 px-3">TAGS</th>
                  <th className="py-2.5 px-3">TRIAGE PROFILE</th>
                  <th className="py-2.5 px-3">STATUS</th>
                  <th className="py-2.5 px-3 text-right">ACTION</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-[11px]">
                {filteredSamples.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="py-6 text-center text-slate-500 italic font-sans">
                      {harvesterSearch || harvesterFeedFilter !== 'all'
                        ? 'No harvested samples match filter criteria.'
                        : 'No samples harvested yet. Click "Trigger OSINT Crawl ⚡" above to poll feeds.'}
                    </td>
                  </tr>
                ) : (
                  filteredSamples.map((sample, idx) => (
                    <tr key={idx} className="hover:bg-slate-900/60 transition-colors">
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className="px-2 py-0.5 rounded-full bg-purple-500/15 text-purple-300 border border-purple-500/30 text-[10px] font-bold">
                          {sample.source_feed}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-white font-bold whitespace-nowrap">
                        {sample.sample_name}
                      </td>
                      <td className="py-2.5 px-3 text-cyan-400 whitespace-nowrap">
                        <code>{sample.sample_sha256.slice(0, 16)}...</code>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="flex gap-1">
                          {sample.tags.slice(0, 3).map((tag, tIdx) => (
                            <span key={tIdx} className="px-1.5 py-0.2 rounded bg-slate-800 text-slate-300 text-[9px]">
                              {tag}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className="text-amber-400 font-bold">{sample.triage_profile}</span>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 text-[10px] font-bold">
                          {sample.status.toUpperCase()}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap text-right">
                        <button
                          type="button"
                          onClick={() => navigate(`/intel?q=${encodeURIComponent(sample.sample_sha256)}`)}
                          className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 text-cyan-300 border border-slate-800 text-[10px] font-bold cursor-pointer"
                        >
                          Intel ➔
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Section 4: Enterprise RBAC API Keys & Immutable Audit Trail */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {/* Scoped API Key Management Card */}
          <div className="p-4 rounded-2xl bg-slate-950/70 border border-slate-800/80 space-y-3 shadow-lg">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-200 uppercase">
                <Key className="w-4 h-4 text-cyan-400" />
                <span>Enterprise Scoped API Keys (RBAC)</span>
              </div>
              <button
                type="button"
                id="btn-generate-key"
                onClick={() => {
                  setGeneratedRawToken(null);
                  setShowCreateKeyModal(true);
                }}
                className="flex items-center gap-1 px-3 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-300 text-xs font-mono font-bold transition-all cursor-pointer shadow-sm"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Generate Key</span>
              </button>
            </div>

            <div className="border border-slate-800 rounded-xl overflow-hidden bg-slate-900/40">
              <table className="w-full text-left text-xs font-mono border-collapse">
                <thead>
                  <tr className="bg-slate-900/90 border-b border-slate-800 text-slate-400 text-[11px]">
                    <th className="py-2 px-3">KEY NAME</th>
                    <th className="py-2 px-3">PREFIX</th>
                    <th className="py-2 px-3">ROLE</th>
                    <th className="py-2 px-3">RATE LIMIT</th>
                    <th className="py-2 px-3 text-right">ACTIONS</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-[11px]">
                  {keysLocked && apiKeys.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-slate-400 font-sans">
                        <div className="flex flex-col items-center gap-2">
                          <span>🔒 Administrator API Key required to inspect &amp; manage cluster API keys.</span>
                          <button
                            type="button"
                            id="btn-cluster-unlock-keys"
                            onClick={() => openAuthUnlockModal('Administrator API Key required to manage Cluster API Keys.')}
                            className="px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 font-mono text-xs font-bold cursor-pointer transition-colors"
                          >
                            Unlock Admin Session
                          </button>
                        </div>
                      </td>
                    </tr>
                  ) : apiKeys.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-slate-500 italic font-sans">
                        No API keys configured. Click &quot;Generate Key&quot; to issue RBAC credentials.
                      </td>
                    </tr>
                  ) : (
                    apiKeys.map((key) => (
                      <tr key={key.key_id} className="hover:bg-slate-900/60 transition-colors">
                        <td className="py-2 px-3 text-slate-200 font-bold whitespace-nowrap">
                          {key.name}
                        </td>
                        <td className="py-2 px-3 text-cyan-400 whitespace-nowrap">
                          <code>{key.key_prefix}</code>
                        </td>
                        <td className="py-2 px-3 whitespace-nowrap">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                              key.role === 'admin'
                                ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                                : key.role === 'analyst'
                                ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30'
                                : 'bg-slate-800 text-slate-300 border-slate-700'
                            }`}
                          >
                            {key.role.toUpperCase()}
                          </span>
                        </td>
                        <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                          {key.rate_limit_per_min} req/min
                        </td>
                        <td className="py-2 px-3 whitespace-nowrap text-right">
                          {key.revoked ? (
                            <span className="text-slate-500 italic">Revoked</span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => handleRevokeKey(key.key_id)}
                              className="text-rose-400 hover:text-rose-200 transition-colors cursor-pointer p-1"
                              title="Revoke key permanently"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Immutable Security Audit Trail Card */}
          <div className="p-4 rounded-2xl bg-slate-950/70 border border-slate-800/80 space-y-3 shadow-lg">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-200 uppercase">
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span>Immutable Security Audit Log</span>
              </div>
              <span className="text-[10px] font-mono text-slate-500">
                Tamper-resistant append-only
              </span>
            </div>

            <div className="border border-slate-800 rounded-xl overflow-hidden bg-slate-900/40">
              <table className="w-full text-left text-xs font-mono border-collapse">
                <thead>
                  <tr className="bg-slate-900/90 border-b border-slate-800 text-slate-400 text-[11px]">
                    <th className="py-2 px-3">TIMESTAMP</th>
                    <th className="py-2 px-3">ACTION</th>
                    <th className="py-2 px-3">RESOURCE</th>
                    <th className="py-2 px-3">ACTOR</th>
                    <th className="py-2 px-3">CLIENT IP</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-[11px]">
                  {auditLogs.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-6 text-center text-slate-500 italic font-sans">
                        No security audit events recorded.
                      </td>
                    </tr>
                  ) : (
                    auditLogs.slice(0, 8).map((log) => (
                      <tr key={log.log_id} className="hover:bg-slate-900/60 transition-colors">
                        <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                          {new Date(log.timestamp * 1000).toLocaleTimeString()}
                        </td>
                        <td className="py-2 px-3 whitespace-nowrap font-bold text-cyan-300">
                          {log.action}
                        </td>
                        <td className="py-2 px-3 text-slate-300 whitespace-nowrap">
                          {log.resource_type}/{log.resource_id.slice(0, 8)}
                        </td>
                        <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                          {log.actor_id.slice(0, 10)}
                        </td>
                        <td className="py-2 px-3 text-slate-500 whitespace-nowrap">
                          {log.ip_address}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>

      {/* Modernized Enqueue Task Modal (Wave 6/11 System) */}
      {showEnqueueModal && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150"
          onClick={() => setShowEnqueueModal(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-[#030712] border border-cyan-500/30 rounded-2xl w-full max-w-lg p-6 space-y-4 shadow-2xl font-mono text-xs select-none"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <div className="p-1 rounded bg-cyan-500/20 text-cyan-400 border border-cyan-500/30">
                  <Plus className="w-4 h-4" />
                </div>
                <h3 id="enqueue-modal-title" className="text-sm font-bold text-white uppercase tracking-wider">
                  Enqueue Detonation Task
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setShowEnqueueModal(false)}
                className="text-slate-400 hover:text-white text-xs cursor-pointer p-1"
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleEnqueueTask} className="space-y-3.5">
              <div>
                <label className="block text-slate-400 uppercase font-bold text-[10px] mb-1">
                  Optional Sample File Upload (Auto-Dispatches Worker)
                </label>
                <input
                  id="task-input-file"
                  type="file"
                  onChange={(e) => {
                    const f = e.target.files?.[0] || null;
                    setEnqueueFile(f);
                    if (f) {
                      setEnqueueFilename(f.name);
                    }
                  }}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-1.5 text-slate-300 text-xs font-mono file:mr-3 file:py-1 file:px-2.5 file:rounded-lg file:border-0 file:bg-cyan-500/20 file:text-cyan-300 file:font-bold"
                />
              </div>

              <div>
                <label className="block text-slate-400 uppercase font-bold text-[10px] mb-1">
                  Sample SHA-256 Digest
                </label>
                <input
                  id="task-input-hash"
                  type="text"
                  placeholder="e.g. 7093010129cb020c5cb7d2943bc0cf425872eb74366dd579b51247042fbe90e1"
                  value={enqueueHash}
                  onChange={(e) => setEnqueueHash(e.target.value)}
                  required={!enqueueFile}
                  className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-cyan-200 focus:outline-none focus:border-cyan-500/50 text-xs font-mono"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 uppercase font-bold text-[10px] mb-1">
                    Filename
                  </label>
                  <input
                    id="task-input-filename"
                    type="text"
                    placeholder="crypto_miner_sim.sh"
                    value={enqueueFilename}
                    onChange={(e) => setEnqueueFilename(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-white focus:outline-none focus:border-cyan-500/50 text-xs font-mono"
                  />
                </div>

                <div>
                  <label className="block text-slate-400 uppercase font-bold text-[10px] mb-1">
                    Timeout (Seconds)
                  </label>
                  <input
                    id="task-input-timeout"
                    type="number"
                    min={10}
                    max={600}
                    value={enqueueTimeout}
                    onChange={(e) => setEnqueueTimeout(Number(e.target.value))}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-white focus:outline-none focus:border-cyan-500/50 text-xs font-mono"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 uppercase font-bold text-[10px] mb-1">
                    Target OS Profile
                  </label>
                  <select
                    id="task-select-profile"
                    value={enqueueProfile}
                    onChange={(e) => setEnqueueProfile(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-cyan-300 focus:outline-none focus:border-cyan-500/50 text-xs font-mono"
                  >
                    <option value="linux_alpine">Linux Alpine (MicroVM 500ms)</option>
                    <option value="linux_ubuntu">Linux Ubuntu (Full glibc)</option>
                    <option value="windows_10">Windows 10 Pro (Sysmon)</option>
                    <option value="linux_mips">Linux MIPS (IoT Router)</option>
                    <option value="linux_arm64">Linux ARM64 (IoT Gateway)</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-400 uppercase font-bold text-[10px] mb-1">
                    Priority Lane
                  </label>
                  <select
                    id="task-select-priority"
                    value={enqueuePriority}
                    onChange={(e: any) => setEnqueuePriority(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-cyan-300 focus:outline-none focus:border-cyan-500/50 text-xs font-mono"
                  >
                    <option value="high">HIGH (Interactive Analyst)</option>
                    <option value="normal">NORMAL (API Submissions)</option>
                    <option value="batch">BATCH (Threat Harvester)</option>
                  </select>
                </div>
              </div>

              <div className="flex justify-end gap-2.5 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowEnqueueModal(false)}
                  className="px-3.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white cursor-pointer font-bold"
                >
                  Cancel
                </button>
                <button
                  id="btn-submit-task"
                  type="submit"
                  disabled={enqueueSubmitting}
                  className="px-4 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-all disabled:opacity-50 cursor-pointer shadow-md shadow-cyan-950/50"
                >
                  {enqueueSubmitting ? 'Submitting...' : 'Schedule Task'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Modernized API Key Creation Modal (Wave 6/11 System) */}
      {showCreateKeyModal && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150"
          onClick={() => setShowCreateKeyModal(false)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-[#030712] border border-cyan-500/30 rounded-2xl w-full max-w-md p-6 space-y-4 shadow-2xl font-mono text-xs select-none"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <div className="p-1 rounded bg-cyan-500/20 text-cyan-400 border border-cyan-500/30">
                  <Key className="w-4 h-4" />
                </div>
                <h3 className="text-sm font-bold text-white uppercase tracking-wider">
                  Generate Scoped API Key
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setShowCreateKeyModal(false)}
                className="text-slate-400 hover:text-white text-xs cursor-pointer p-1"
              >
                ✕
              </button>
            </div>

            {generatedRawToken ? (
              <div className="space-y-3.5">
                <div className="p-3.5 rounded-xl bg-amber-950/30 border border-amber-500/40 text-amber-200 text-xs">
                  <div className="flex items-center gap-2 font-bold mb-1 text-amber-400">
                    <AlertTriangle className="w-4 h-4 shrink-0" />
                    <span>Copy Your API Secret Token</span>
                  </div>
                  <p className="text-[11px] font-sans text-slate-300">
                    This token is shown only once and cannot be retrieved again. Store it securely.
                  </p>
                </div>

                <div className="flex items-center justify-between p-3 rounded-xl bg-black border border-slate-800 font-mono text-xs">
                  <code id="raw-token-display" className="text-cyan-300 select-all break-all">{generatedRawToken}</code>
                  <button
                    type="button"
                    id="btn-copy-token"
                    onClick={() => copyToClipboard(generatedRawToken, 'new-token')}
                    className="ml-2.5 px-2.5 py-1 rounded bg-slate-900 border border-slate-800 text-slate-300 hover:text-white flex items-center gap-1.5 text-[11px] font-bold uppercase shrink-0 cursor-pointer"
                  >
                    {copiedKey === 'new-token' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedKey === 'new-token' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>

                <button
                  type="button"
                  id="btn-done-token"
                  onClick={() => setShowCreateKeyModal(false)}
                  className="w-full py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-xs font-bold transition-all cursor-pointer shadow-md shadow-cyan-950/50"
                >
                  Done
                </button>
              </div>
            ) : (
              <form onSubmit={handleCreateApiKey} className="space-y-3.5 font-mono text-xs">
                <div>
                  <label className="block text-slate-400 uppercase font-bold text-[10px] mb-1">
                    Key Description / Name
                  </label>
                  <input
                    id="key-input-name"
                    type="text"
                    placeholder="e.g. CI/CD Ingestion Pipeline"
                    value={newKeyName}
                    onChange={(e) => setNewKeyName(e.target.value)}
                    required
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-white focus:outline-none focus:border-cyan-500/50"
                  />
                </div>

                <div>
                  <label className="block text-slate-400 uppercase font-bold text-[10px] mb-1">
                    Role Tier
                  </label>
                  <select
                    id="key-select-role"
                    value={newKeyRole}
                    onChange={(e: any) => setNewKeyRole(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-cyan-300 focus:outline-none focus:border-cyan-500/50"
                  >
                    <option value="analyst">Analyst (Detonate, Fork, SQL, Export)</option>
                    <option value="auditor">Auditor (Read-Only Vault, Reports, Audit)</option>
                    <option value="admin">Admin (Full Cluster &amp; Key Governance)</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-400 uppercase font-bold text-[10px] mb-1">
                    Rate Limit (req/min)
                  </label>
                  <input
                    id="key-input-ratelimit"
                    type="number"
                    value={newKeyRateLimit}
                    onChange={(e) => setNewKeyRateLimit(Number(e.target.value))}
                    min={10}
                    max={1200}
                    className="w-full bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 text-white focus:outline-none focus:border-cyan-500/50"
                  />
                </div>

                <div className="flex justify-end gap-2.5 pt-3 border-t border-slate-800">
                  <button
                    type="button"
                    onClick={() => setShowCreateKeyModal(false)}
                    className="px-3.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white cursor-pointer font-bold"
                  >
                    Cancel
                  </button>
                  <button
                    id="btn-submit-key"
                    type="submit"
                    className="px-4 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-bold cursor-pointer transition-all shadow-md shadow-cyan-950/50"
                  >
                    Generate Token
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* Global Toast */}
      {toastMessage && (
        <div
          id="cluster-toast"
          className="fixed bottom-5 right-5 px-4 py-2 bg-slate-950 border border-cyan-500/40 text-cyan-300 rounded-xl shadow-2xl font-mono text-xs z-50 flex items-center gap-2 animate-in slide-in-from-bottom-2 duration-200"
        >
          <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse"></span>
          <span>{toastMessage}</span>
        </div>
      )}
    </div>
  );
};
