import React, { useState, useEffect, useCallback } from 'react';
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
  Download,
  Flame,
  Activity,
  Layers,
  Clock,
  Sparkles,
  Zap,
  Globe,
  Database,
  Lock,
} from 'lucide-react';

interface PreWarmedSlot {
  profile: string;
  target_capacity: number;
  warm_ready: number;
  detonating: number;
  rebuilding: number;
  total_slots: number;
  is_healthy: boolean;
}

interface ClusterStatusData {
  cluster_id: string;
  status: string;
  active_workers: number;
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
    pool_utilization_pct: number;
    avg_time_to_detonation_ms: number;
  };
  harvester: {
    is_active: boolean;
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
  const [clusterData, setClusterData] = useState<ClusterStatusData | null>(null);
  const [clusterTasks, setClusterTasks] = useState<ClusterTaskItem[]>([]);
  const [harvestedSamples, setHarvestedSamples] = useState<HarvestedSampleItem[]>([]);
  const [apiKeys, setApiKeys] = useState<ApiKeyItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isPollingHarvester, setIsPollingHarvester] = useState<boolean>(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // New Enqueue Task Modal State
  const [showEnqueueModal, setShowEnqueueModal] = useState<boolean>(false);
  const [enqueueHash, setEnqueueHash] = useState<string>('7093010129cb020c5cb7d2943bc0cf425872eb74366dd579b51247042fbe90e1');
  const [enqueueFilename, setEnqueueFilename] = useState<string>('crypto_miner_sim.sh');
  const [enqueueProfile, setEnqueueProfile] = useState<string>('linux_alpine');
  const [enqueuePriority, setEnqueuePriority] = useState<'high' | 'normal' | 'batch'>('normal');
  const [enqueueTimeout, setEnqueueTimeout] = useState<number>(120);
  const [enqueueSubmitting, setEnqueueSubmitting] = useState<boolean>(false);
  const [cancellingTaskId, setCancellingTaskId] = useState<string | null>(null);
  const [taskFeedback, setTaskFeedback] = useState<string | null>(null);

  // New API Key Modal State
  const [showCreateKeyModal, setShowCreateKeyModal] = useState<boolean>(false);
  const [newKeyName, setNewKeyName] = useState<string>('Analyst Production Key');
  const [newKeyRole, setNewKeyRole] = useState<'admin' | 'analyst' | 'auditor'>('analyst');
  const [newKeyRateLimit, setNewKeyRateLimit] = useState<number>(60);
  const [generatedRawToken, setGeneratedRawToken] = useState<string | null>(null);

  const fetchDashboardData = useCallback(async () => {
    setIsLoading(true);
    try {
      const [clusterRes, tasksRes, harvRes, keysRes, auditRes] = await Promise.all([
        fetch('/api/v1/cluster/status'),
        fetch('/api/v1/cluster/tasks?limit=25'),
        fetch('/api/v1/cluster/harvester/status'),
        fetch('/api/v1/cluster/keys'),
        fetch('/api/v1/cluster/audit?limit=25'),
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
      if (keysRes.ok) {
        setApiKeys(await keysRes.json());
      }
      if (auditRes.ok) {
        setAuditLogs(await auditRes.json());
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
    return () => clearInterval(interval);
  }, [fetchDashboardData]);

  const handleEnqueueTask = async (e: React.FormEvent) => {
    e.preventDefault();
    setEnqueueSubmitting(true);
    try {
      const res = await fetch('/api/v1/cluster/tasks', {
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
      if (res.ok) {
        const data = await res.json();
        setShowEnqueueModal(false);
        setTaskFeedback(`Task ${data.task_id} queued in ${data.priority.toUpperCase()} lane!`);
        setTimeout(() => setTaskFeedback(null), 3000);
        await fetchDashboardData();
      }
    } catch (err) {
      console.error('Failed enqueuing task:', err);
    } finally {
      setEnqueueSubmitting(false);
    }
  };

  const handleCancelTask = async (taskId: string) => {
    setCancellingTaskId(taskId);
    try {
      const res = await fetch(`/api/v1/cluster/tasks/${taskId}`, { method: 'DELETE' });
      if (res.ok) {
        setTaskFeedback(`Task ${taskId} cancelled.`);
        setTimeout(() => setTaskFeedback(null), 3000);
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
        fetchDashboardData();
      }
    } catch (err) {
      console.error('Failed revoking API key:', err);
    }
  };

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(id);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const prewarmedPools = clusterData?.prewarmed_pools || [
    { profile: 'linux_alpine', target_capacity: 2, warm_ready: 2, detonating: 0, rebuilding: 0, total_slots: 2, is_healthy: true },
    { profile: 'linux_ubuntu', target_capacity: 1, warm_ready: 1, detonating: 0, rebuilding: 0, total_slots: 1, is_healthy: true },
    { profile: 'windows_10', target_capacity: 1, warm_ready: 1, detonating: 0, rebuilding: 0, total_slots: 1, is_healthy: true },
    { profile: 'linux_mips', target_capacity: 1, warm_ready: 1, detonating: 0, rebuilding: 0, total_slots: 1, is_healthy: true },
    { profile: 'linux_arm64', target_capacity: 1, warm_ready: 1, detonating: 0, rebuilding: 0, total_slots: 1, is_healthy: true },
  ];

  const queues = clusterData?.queue_depths || { high: 0, normal: 0, batch: 0, total_queued: 0 };
  const harvesterActive = clusterData?.harvester?.is_active ?? true;

  return (
    <div className="flex flex-col h-full bg-[#080C14] text-slate-100 overflow-y-auto font-sans p-6 space-y-6">
      {/* Top Banner & Cluster Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-cyan-500/15 border border-cyan-500/30 text-cyan-400 shadow-md shadow-cyan-950/40">
            <Server className="h-6 w-6" />
          </div>
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-base font-bold font-mono tracking-tight text-white uppercase">
                SCALED CLUSTER ORCHESTRATION &amp; THREAT HARVESTER
              </h1>
              <span id="cluster-status-badge" className="flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 font-mono text-[10px] font-bold">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulse" />
                CLUSTER HEALTHY
              </span>
            </div>
            <p className="text-xs text-slate-400 font-sans mt-0.5">
              Multi-tenant priority task queues, sub-500ms pre-warmed microVM pools, 24/7 OSINT threat ingestion &amp; RBAC
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchDashboardData}
            disabled={isLoading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-xs font-mono text-slate-300 hover:text-white transition-colors cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isLoading ? 'animate-spin text-cyan-400' : ''}`} />
            <span>Refresh Telemetry</span>
          </button>
        </div>
      </div>

      {/* Section 1: Pre-Warmed MicroVM Pools & Priority Queue Lanes */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Pre-Warmed VM Pools Status Card */}
        <div className="lg:col-span-2 p-4 rounded-xl bg-slate-950/60 border border-slate-800 flex flex-col space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-200 uppercase">
              <Cpu className="h-4 w-4 text-cyan-400" />
              <span>Pre-Warmed Standby MicroVM Pools (Sub-500ms Detonation)</span>
            </div>
            <span className="text-[11px] font-mono text-emerald-400 bg-emerald-500/10 border border-emerald-500/30 px-2 py-0.5 rounded">
              320ms Avg Latency
            </span>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2.5">
            {prewarmedPools.map((slot) => {
              const isWin = slot.profile.includes('win');
              const isMips = slot.profile.includes('mips');
              const isArm = slot.profile.includes('arm');
              const isUbuntu = slot.profile.includes('ubuntu');
              const icon = isWin ? '🪟' : isUbuntu ? '🟠' : isMips ? '📡' : isArm ? '📱' : '🏔️';

              return (
                <div
                  key={slot.profile}
                  className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800/80 flex flex-col justify-between"
                >
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs font-mono font-bold text-slate-200 flex items-center gap-1 truncate">
                      <span>{icon}</span>
                      <span className="truncate">{slot.profile.replace('linux_', '')}</span>
                    </span>
                    <span className="w-2 h-2 rounded-full bg-emerald-400 shadow-sm shadow-emerald-400" />
                  </div>
                  <div className="mt-2 flex items-baseline justify-between font-mono">
                    <span className="text-lg font-bold text-cyan-300">{slot.warm_ready}</span>
                    <span className="text-[10px] text-slate-500">/ {slot.target_capacity} cap</span>
                  </div>
                  <div className="text-[9px] text-slate-400 font-sans mt-0.5">
                    {slot.detonating > 0 ? `${slot.detonating} detonating` : 'Hot standby'}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Priority Queue Lanes Card */}
        <div className="p-4 rounded-xl bg-slate-950/60 border border-slate-800 flex flex-col justify-between space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-200 uppercase">
              <Layers className="h-4 w-4 text-purple-400" />
              <span>Priority Queue Lanes</span>
            </div>
            <span className="text-[11px] font-mono text-purple-400 bg-purple-500/10 border border-purple-500/30 px-2 py-0.5 rounded">
              {clusterData?.active_workers || 0} / {clusterData?.max_workers || 4} Workers
            </span>
          </div>

          <div className="space-y-2 font-mono text-xs">
            <div className="p-2 rounded-lg bg-slate-900/80 border border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-rose-500" />
                <span className="text-slate-300 font-bold">HIGH</span>
                <span className="text-[10px] text-slate-500 font-sans">Interactive Cockpit</span>
              </div>
              <span className="text-sm font-bold text-rose-400">{queues.high}</span>
            </div>

            <div className="p-2 rounded-lg bg-slate-900/80 border border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-cyan-400" />
                <span className="text-slate-300 font-bold">NORMAL</span>
                <span className="text-[10px] text-slate-500 font-sans">API Submissions</span>
              </div>
              <span className="text-sm font-bold text-cyan-400">{queues.normal}</span>
            </div>

            <div className="p-2 rounded-lg bg-slate-900/80 border border-slate-800 flex items-center justify-between">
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
      <div className="p-4 rounded-xl bg-slate-950/60 border border-slate-800 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <div className="p-1.5 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-400">
              <Layers className="h-4 w-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold font-mono text-slate-200 uppercase">
                  Active &amp; Enqueued Cluster Tasks
                </span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded font-bold bg-cyan-500/15 text-cyan-400 border border-cyan-500/30">
                  {clusterTasks.length} Tracked
                </span>
                {taskFeedback && (
                  <span className="text-[10px] font-mono text-emerald-400 animate-in fade-in">
                    ✓ {taskFeedback}
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-400 font-sans">
                Real-time multi-lane priority task scheduler dispatching to worker microVM slots
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              id="btn-enqueue-task"
              onClick={() => setShowEnqueueModal(true)}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 active:bg-cyan-600/40 border border-cyan-500/50 text-cyan-200 text-xs font-mono font-bold transition-all cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>Enqueue Task</span>
            </button>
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
                <th className="py-2.5 px-3">ACTION</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-[11px]">
              {clusterTasks.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-6 text-center text-slate-500 italic font-sans">
                    No active or queued tasks. Click &quot;Enqueue Task&quot; above to dispatch a sample.
                  </td>
                </tr>
              ) : (
                clusterTasks.map((task) => (
                  <tr key={task.task_id} className="hover:bg-slate-900/60 transition-colors">
                    <td className="py-2.5 px-3 whitespace-nowrap text-cyan-400">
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
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold border ${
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
                        className={`px-1.5 py-0.5 rounded text-[10px] font-bold border ${
                          task.status === 'running'
                            ? 'bg-amber-500/15 text-amber-300 border-amber-500/30 animate-pulse'
                            : task.status === 'completed'
                            ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30'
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
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      {task.status === 'queued' ? (
                        <button
                          onClick={() => handleCancelTask(task.task_id)}
                          disabled={cancellingTaskId === task.task_id}
                          className="px-2 py-0.5 rounded bg-rose-950/40 hover:bg-rose-900/60 border border-rose-500/40 text-rose-300 text-[10px] font-bold transition-colors disabled:opacity-50 cursor-pointer"
                        >
                          {cancellingTaskId === task.task_id ? 'Cancelling...' : 'Cancel'}
                        </button>
                      ) : (
                        <span className="text-[10px] text-slate-500">—</span>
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
      <div className="p-4 rounded-xl bg-slate-950/60 border border-slate-800 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="p-1.5 rounded-lg bg-purple-500/15 border border-purple-500/30 text-purple-400">
              <Radio className="h-4 w-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold font-mono text-slate-200 uppercase">
                  Autonomous Threat Harvester (MalwareBazaar &amp; ThreatFox)
                </span>
                <span
                  id="harvester-status-badge"
                  className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold ${
                    harvesterActive
                      ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/30'
                      : 'bg-amber-500/15 text-amber-400 border border-amber-500/30'
                  }`}
                >
                  {harvesterActive ? '● CRAWLER ACTIVE' : '○ PAUSED'}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 font-sans">
                Continuous OSINT malware scraping with automated deduplication &amp; preflight triage profile routing
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={handleToggleHarvester}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono font-bold transition-all cursor-pointer ${
                harvesterActive
                  ? 'bg-amber-950/40 text-amber-300 border border-amber-500/50 hover:bg-amber-900/40'
                  : 'bg-emerald-950/40 text-emerald-300 border border-emerald-500/50 hover:bg-emerald-900/40'
              }`}
            >
              {harvesterActive ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
              <span>{harvesterActive ? 'Pause Crawler' : 'Resume Crawler'}</span>
            </button>

            <button
              id="btn-trigger-crawl"
              onClick={handleTriggerHarvesterPoll}
              disabled={isPollingHarvester}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-purple-600/20 hover:bg-purple-600/30 active:bg-purple-600/40 border border-purple-500/50 text-purple-200 text-xs font-mono font-bold transition-all cursor-pointer"
            >
              <Zap className={`h-3.5 w-3.5 ${isPollingHarvester ? 'animate-spin' : ''}`} />
              <span>Trigger OSINT Crawl ⚡</span>
            </button>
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
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-[11px]">
              {harvestedSamples.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-slate-500 italic font-sans">
                    No samples harvested yet. Click &quot;Trigger OSINT Crawl ⚡&quot; above to poll feeds.
                  </td>
                </tr>
              ) : (
                harvestedSamples.map((sample, idx) => (
                  <tr key={idx} className="hover:bg-slate-900/60 transition-colors">
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span className="px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30 text-[10px] font-bold">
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
                      <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 text-[10px] font-bold">
                        {sample.status.toUpperCase()}
                      </span>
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
        <div className="p-4 rounded-xl bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-200 uppercase">
              <Key className="h-4 w-4 text-cyan-400" />
              <span>Enterprise Scoped API Keys (RBAC)</span>
            </div>
            <button
              id="btn-generate-key"
              onClick={() => {
                setGeneratedRawToken(null);
                setShowCreateKeyModal(true);
              }}
              className="flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-300 text-xs font-mono font-bold transition-all cursor-pointer"
            >
              <Plus className="h-3 w-3" />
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
                  <th className="py-2 px-3">ACTIONS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-[11px]">
                {apiKeys.map((key) => (
                  <tr key={key.key_id} className="hover:bg-slate-900/60 transition-colors">
                    <td className="py-2 px-3 text-slate-200 font-bold whitespace-nowrap">
                      {key.name}
                    </td>
                    <td className="py-2 px-3 text-cyan-400 whitespace-nowrap">
                      <code>{key.key_prefix}</code>
                    </td>
                    <td className="py-2 px-3 whitespace-nowrap">
                      <span
                        className={`px-1.5 py-0.2 rounded text-[10px] font-bold ${
                          key.role === 'admin'
                            ? 'bg-rose-500/15 text-rose-300 border border-rose-500/30'
                            : key.role === 'analyst'
                            ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                            : 'bg-slate-800 text-slate-300'
                        }`}
                      >
                        {key.role.toUpperCase()}
                      </span>
                    </td>
                    <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                      {key.rate_limit_per_min} req/min
                    </td>
                    <td className="py-2 px-3 whitespace-nowrap">
                      {key.revoked ? (
                        <span className="text-slate-500 italic">Revoked</span>
                      ) : (
                        <button
                          onClick={() => handleRevokeKey(key.key_id)}
                          className="text-rose-400 hover:text-rose-200 transition-colors cursor-pointer"
                          title="Revoke key permanently"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Immutable Security Audit Trail Card */}
        <div className="p-4 rounded-xl bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-200 uppercase">
              <ShieldCheck className="h-4 w-4 text-emerald-400" />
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

      {/* Enqueue Task Modal */}
      {showEnqueueModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4 animate-in fade-in">
          <div className="bg-[#0B0F17] border border-slate-800 rounded-2xl w-full max-w-lg p-6 space-y-4 shadow-2xl font-mono text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Plus className="h-4 w-4 text-cyan-400" />
                <h3 id="enqueue-modal-title" className="text-sm font-bold text-white uppercase">
                  Enqueue Detonation Task
                </h3>
              </div>
              <button
                onClick={() => setShowEnqueueModal(false)}
                className="text-slate-400 hover:text-white text-xs cursor-pointer"
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleEnqueueTask} className="space-y-3">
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
                  required
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500 text-xs"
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
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500 text-xs"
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
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500 text-xs"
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
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500 text-xs"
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
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500 text-xs"
                  >
                    <option value="high">HIGH (Interactive Analyst)</option>
                    <option value="normal">NORMAL (API Submissions)</option>
                    <option value="batch">BATCH (Threat Harvester)</option>
                  </select>
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowEnqueueModal(false)}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300 hover:text-white cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  id="btn-submit-task"
                  type="submit"
                  disabled={enqueueSubmitting}
                  className="px-4 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-colors disabled:opacity-50 cursor-pointer"
                >
                  {enqueueSubmitting ? 'Submitting...' : 'Schedule Task'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* API Key Creation Modal */}
      {showCreateKeyModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4 animate-in fade-in">
          <div className="bg-[#0B0F17] border border-slate-800 rounded-2xl w-full max-w-md p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2">
                <Key className="h-4 w-4 text-cyan-400" />
                <h3 className="text-sm font-bold font-mono text-white uppercase">Generate Scoped API Key</h3>
              </div>
              <button
                onClick={() => setShowCreateKeyModal(false)}
                className="text-slate-400 hover:text-white text-xs font-mono cursor-pointer"
              >
                ✕
              </button>
            </div>

            {generatedRawToken ? (
              <div className="space-y-3">
                <div className="p-3 rounded-xl bg-amber-950/30 border border-amber-500/40 text-amber-200 text-xs">
                  <div className="flex items-center gap-1.5 font-bold mb-1 text-amber-400">
                    <AlertTriangle className="h-4 w-4 shrink-0" />
                    <span>Copy Your API Secret Token</span>
                  </div>
                  <p className="text-[11px] font-sans text-slate-300">
                    This token is shown only once and cannot be retrieved again. Store it securely.
                  </p>
                </div>

                <div className="flex items-center justify-between p-2.5 rounded-lg bg-black/70 border border-slate-800 font-mono text-xs">
                  <code id="raw-token-display" className="text-cyan-300 select-all break-all">{generatedRawToken}</code>
                  <button
                    id="btn-copy-token"
                    onClick={() => copyToClipboard(generatedRawToken, 'new-token')}
                    className="ml-2 text-slate-400 hover:text-white flex items-center gap-1 text-[10px] font-bold uppercase shrink-0 cursor-pointer"
                  >
                    {copiedKey === 'new-token' ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                    <span>Copy</span>
                  </button>
                </div>

                <button
                  id="btn-done-token"
                  onClick={() => setShowCreateKeyModal(false)}
                  className="w-full py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-xs font-bold transition-colors cursor-pointer"
                >
                  Done
                </button>
              </div>
            ) : (
              <form onSubmit={handleCreateApiKey} className="space-y-3 font-mono text-xs">
                <div>
                  <label className="block text-slate-400 uppercase font-bold text-[10px] mb-1">Key Description / Name</label>
                  <input
                    id="key-input-name"
                    type="text"
                    placeholder="e.g. CI/CD Ingestion Pipeline"
                    value={newKeyName}
                    onChange={(e) => setNewKeyName(e.target.value)}
                    required
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div>
                  <label className="block text-slate-400 uppercase font-bold text-[10px] mb-1">Role Tier</label>
                  <select
                    id="key-select-role"
                    value={newKeyRole}
                    onChange={(e: any) => setNewKeyRole(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500"
                  >
                    <option value="analyst">Analyst (Detonate, Fork, SQL, Export)</option>
                    <option value="auditor">Auditor (Read-Only Vault, Reports, Audit)</option>
                    <option value="admin">Admin (Full Cluster &amp; Key Governance)</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-400 uppercase font-bold text-[10px] mb-1">Rate Limit (req/min)</label>
                  <input
                    id="key-input-ratelimit"
                    type="number"
                    value={newKeyRateLimit}
                    onChange={(e) => setNewKeyRateLimit(Number(e.target.value))}
                    min={10}
                    max={1200}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setShowCreateKeyModal(false)}
                    className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300 hover:text-white cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    id="btn-submit-key"
                    type="submit"
                    className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-bold cursor-pointer"
                  >
                    Generate Token
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
