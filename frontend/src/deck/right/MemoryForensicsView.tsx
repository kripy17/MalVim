import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Cpu,
  Camera,
  Play,
  AlertTriangle,
  ShieldAlert,
  Terminal,
  Binary,
  Layers,
  Network,
  GitCompare,
  RefreshCw,
  Eye,
  CheckCircle2,
  Clock,
  ChevronRight,
  ChevronDown,
  Copy,
  Check,
  ExternalLink,
  X,
} from 'lucide-react';
import { useTelemetryContext } from '../../context/TelemetryContext';

interface HiddenProcess {
  pid: number;
  ppid: number;
  name: string;
  offset: string;
  detection_method: string;
  details: string;
}

interface MalfindRegion {
  pid: number;
  process_name: string;
  vad_start: string;
  vad_end: string;
  protection: string;
  tag: string;
  entropy: number;
  disassembly: string[];
  hex_dump: string;
  suspicious_strings: string[];
}

interface NetworkSocket {
  protocol: string;
  local_addr: string;
  local_port: number;
  foreign_addr: string;
  foreign_port: number;
  state: string;
  pid: number;
  process_name: string;
}

interface SsdtHook {
  table_index: number;
  symbol: string;
  original_addr: string;
  hooked_addr: string;
  module_owner: string;
  is_hooked: boolean;
}

interface VolatilityScanResult {
  dump_path: string;
  file_size_bytes: number;
  scanned_at: number;
  engine_version: string;
  hidden_processes: HiddenProcess[];
  malfind_regions: MalfindRegion[];
  network_sockets: NetworkSocket[];
  ssdt_hooks: SsdtHook[];
  summary: {
    hidden_process_count?: number;
    malfind_regions_count?: number;
    network_sockets_count?: number;
    ssdt_hooks_count?: number;
    threat_verdict?: string;
  };
}

interface DumpInfo {
  filename: string;
  relative_path?: string;
  source?: 'qmp_phys' | 'guest_proc_mem' | 'synthetic' | string;
  path: string;
  size_bytes: number;
  created_at: number;
}

interface MemoryDiffItem {
  change_type: string;
  address: string;
  size_bytes: number;
  protection: string;
  entropy_delta: number;
  details: string;
}

interface MemoryDiffReport {
  session_id: string;
  time_delta_sec: number;
  new_allocations_count: number;
  modified_code_count: number;
  injected_rwx_count: number;
  entropy_surges_count: number;
  verdict_impact: string;
  diff_items: MemoryDiffItem[];
}

interface MemoryForensicsViewProps {
  sessionId?: string;
  isReadOnly?: boolean;
  isLiveSession?: boolean;
}

export const MemoryForensicsView: React.FC<MemoryForensicsViewProps> = ({
  sessionId,
  isReadOnly,
  isLiveSession,
}) => {
  const isReplayReadOnly = Boolean(
    isReadOnly ?? (isLiveSession === false || !sessionId || sessionId === 'standby')
  );
  const navigate = useNavigate();
  const { session, sendPayloadToCyberChef } = useTelemetryContext();
  const isLinuxProfile = (session?.osProfile || '').toLowerCase().includes('linux');

  const [dumps, setDumps] = useState<DumpInfo[]>([]);
  const [selectedDump, setSelectedDump] = useState<string>('');
  const [scanResult, setScanResult] = useState<VolatilityScanResult | null>(null);
  const [diffReport, setDiffReport] = useState<MemoryDiffReport | null>(null);

  const [activeSection, setActiveSection] = useState<'malfind' | 'hidden' | 'network' | 'diff'>('malfind');
  const [malfindMode, setMalfindMode] = useState<'disasm' | 'hex'>('disasm');
  const [inspectingRegion, setInspectingRegion] = useState<MalfindRegion | null>(null);
  const [drawerTab, setDrawerTab] = useState<'hex' | 'disasm'>('hex');
  const [copiedType, setCopiedType] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [capturing, setCapturing] = useState<boolean>(false);
  const [diffing, setDiffing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const [diffT1, setDiffT1] = useState<string>('');
  const [diffT2, setDiffT2] = useState<string>('');

  // Handle escape key to close drawer
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && inspectingRegion) {
        setInspectingRegion(null);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [inspectingRegion]);

  // Fetch available dumps for this session
  const fetchDumps = useCallback(async () => {
    if (!sessionId) return;
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/memory/dumps`);
      if (resp.ok) {
        const data: DumpInfo[] = await resp.json();
        setDumps(data);
        if (data.length > 0) {
          const getRef = (d: DumpInfo) => d.relative_path || d.filename;
          const validRefs = new Set(data.map(getRef));
          setSelectedDump((prev) => (prev && validRefs.has(prev) ? prev : getRef(data[data.length - 1])));
          if (data.length >= 2) {
            setDiffT1((prev) => (prev && validRefs.has(prev) ? prev : getRef(data[0])));
            setDiffT2((prev) => (prev && validRefs.has(prev) ? prev : getRef(data[data.length - 1])));
          } else {
            setDiffT1(getRef(data[0]));
            setDiffT2(getRef(data[0]));
          }
        } else {
          setSelectedDump('');
          setDiffT1('');
          setDiffT2('');
        }
      }
    } catch (err: any) {
      console.error('Failed to fetch memory dumps:', err);
    }
  }, [sessionId]);

  useEffect(() => {
    fetchDumps();
  }, [fetchDumps]);

  // Run Volatility scan on selected dump
  const handleRunScan = async (dumpFile?: string) => {
    if (!sessionId) return;
    setLoading(true);
    setError(null);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/memory/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          filename: dumpFile || selectedDump,
          os_profile: session?.osProfile || 'windows_10',
        }),
      });
      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData.detail || 'Failed to scan memory dump');
      }
      const data: VolatilityScanResult = await resp.json();
      setScanResult(data);
    } catch (err: any) {
      setError(err.message || 'Scan error');
    } finally {
      setLoading(false);
    }
  };

  // Trigger memory dump capture
  const handleCaptureDump = async () => {
    if (!sessionId || isReplayReadOnly) return;
    setCapturing(true);
    setError(null);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/memory/dump`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ synthetic: false }),
      });
      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData.detail || 'Failed to capture memory dump');
      }
      const newDump = await resp.json();
      await fetchDumps();
      setSelectedDump(newDump.relative_path || newDump.dump_filename);
      // Auto-scan captured dump
      await handleRunScan(newDump.relative_path || newDump.dump_filename);
    } catch (err: any) {
      setError(err.message || 'Capture error');
    } finally {
      setCapturing(false);
    }
  };

  // Run temporal memory diff between T1 and T2
  const handleRunDiff = async () => {
    if (!sessionId || !diffT1 || !diffT2) return;
    setDiffing(true);
    setError(null);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/memory/diff`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ dump_t1: diffT1, dump_t2: diffT2 }),
      });
      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData.detail || 'Memory diff failed');
      }
      const data: MemoryDiffReport = await resp.json();
      setDiffReport(data);
      setActiveSection('diff');
    } catch (err: any) {
      setError(err.message || 'Diff error');
    } finally {
      setDiffing(false);
    }
  };

  return (
    <div className="flex flex-col h-full bg-[#080C14] text-slate-200 select-none overflow-hidden font-sans">
      {/* Top Controls Toolbar */}
      <div className="p-2.5 bg-[#0a111c] border-b border-[#143554] flex flex-wrap items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2">
          <div className="p-1 rounded bg-cyan-950/60 border border-cyan-500/40 text-cyan-400">
            <Cpu className="w-4 h-4" />
          </div>
          <div>
            <div className="text-[12px] font-bold text-white tracking-wide flex items-center gap-2">
              VOLATILITY 3 MEMORY FORENSICS
              <span className="text-[9px] px-1.5 py-0.2 rounded bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 font-mono">
                Pure Python
              </span>
            </div>
            <div className="text-[10px] text-slate-400 font-mono">
              DKOM Detection • Unbacked RWX Carving • Temporal Diff
            </div>
          </div>
        </div>

        {/* Action Buttons */}
        <div className="flex items-center gap-2">
          {/* Dump selector */}
          {dumps.length > 0 && (
            <select
              value={selectedDump}
              onChange={(e) => setSelectedDump(e.target.value)}
              className="bg-[#050B14] border border-[#143554] text-cyan-400 text-[11px] font-mono rounded px-2 py-1 outline-none focus:border-cyan-500"
            >
              {dumps.map((d) => {
                const ref = d.relative_path || d.filename;
                const srcTag =
                  d.source === 'guest_proc_mem'
                    ? 'proc/mem'
                    : d.source === 'synthetic'
                    ? 'synthetic'
                    : 'qmp';
                return (
                  <option key={ref} value={ref}>
                    [{srcTag}] {d.filename} ({(d.size_bytes / 1024).toFixed(0)} KB)
                  </option>
                );
              })}
            </select>
          )}

          <button
            id="btn-memory-capture-dump"
            onClick={handleCaptureDump}
            disabled={capturing || !sessionId || isReplayReadOnly}
            className="flex items-center gap-1.5 px-2.5 py-1 text-[11.5px] font-semibold bg-[#00d2ff]/20 hover:bg-[#00d2ff]/30 text-[#00d2ff] border border-[#00d2ff]/40 rounded cursor-pointer transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
            title={
              isReplayReadOnly
                ? 'Live QEMU session required to capture physical RAM dump'
                : 'Execute QMP dump-guest-memory or generate synthetic memory snapshot'
            }
          >
            {capturing ? (
              <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Camera className="w-3.5 h-3.5" />
            )}
            <span>Capture Dump</span>
          </button>

          <button
            id="btn-memory-run-scan"
            onClick={() => handleRunScan()}
            disabled={loading || !sessionId || dumps.length === 0}
            className="flex items-center gap-1.5 px-2.5 py-1 text-[11.5px] font-semibold bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-400 border border-emerald-500/40 rounded cursor-pointer transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
            title={
              dumps.length === 0
                ? 'Capture a QMP RAM dump or inspect a process (/proc/<pid>/mem) first'
                : 'Scan selected memory dump with Volatility 3 introspection engine'
            }
          >
            {loading ? (
              <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Play className="w-3.5 h-3.5 fill-current" />
            )}
            <span>Run Scan</span>
          </button>
        </div>
      </div>

      {/* Sub Navigation Bar */}
      <div className="flex items-center justify-between px-3 py-1.5 bg-[#060A10] border-b border-[#143554] text-[11px] shrink-0">
        <div className="flex items-center gap-2">
          <button
            onClick={() => setActiveSection('malfind')}
            className={`px-2 py-0.5 rounded cursor-pointer font-medium transition-colors ${
              activeSection === 'malfind'
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            Malfind ({scanResult?.malfind_regions.length || 0})
          </button>
          <button
            onClick={() => setActiveSection('hidden')}
            className={`px-2 py-0.5 rounded cursor-pointer font-medium transition-colors flex items-center gap-1 ${
              activeSection === 'hidden'
                ? 'bg-red-500/20 text-red-300 border border-red-500/40'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            Hidden Processes ({scanResult?.hidden_processes.length || 0})
            {(scanResult?.hidden_processes.length || 0) > 0 && (
              <span className="w-1.5 h-1.5 rounded-full bg-red-400 animate-pulse" />
            )}
          </button>
          <button
            onClick={() => setActiveSection('network')}
            className={`px-2 py-0.5 rounded cursor-pointer font-medium transition-colors ${
              activeSection === 'network'
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            Sockets & SSDT ({(scanResult?.network_sockets.length || 0) + (scanResult?.ssdt_hooks.length || 0)})
          </button>
          <button
            onClick={() => setActiveSection('diff')}
            className={`px-2 py-0.5 rounded cursor-pointer font-medium transition-colors ${
              activeSection === 'diff'
                ? 'bg-purple-500/20 text-purple-300 border border-purple-500/40'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            Temporal Diff (T1 ↔ T2)
          </button>
        </div>

        {scanResult?.summary?.threat_verdict && (
          <div className="flex items-center gap-1.5 font-mono text-[10px]">
            <span className="text-slate-400">Verdict:</span>
            <span
              className={`px-1.5 py-0.2 rounded font-bold ${
                scanResult.summary.threat_verdict === 'MALICIOUS'
                  ? 'bg-red-500/20 text-red-400 border border-red-500/40'
                  : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40'
              }`}
            >
              {scanResult.summary.threat_verdict}
            </span>
          </div>
        )}
      </div>

      {/* Error notification banner */}
      {error && (
        <div className="p-2 bg-red-950/60 border-b border-red-500/40 text-red-300 text-xs flex items-center gap-2 shrink-0">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span className="truncate">{error}</span>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 overflow-y-auto p-3">
        {/* Empty state when no scan run */}
        {!scanResult && !loading && !diffReport && (
          <div className="flex flex-col items-center justify-center h-full text-center p-6 text-slate-500">
            <Cpu className="w-12 h-12 stroke-[1.2] mb-3 text-cyan-500/40" />
            <div className="text-sm font-semibold text-slate-300 mb-1">
              {dumps.length === 0 ? 'No Memory Dumps Captured Yet' : 'No Memory Scan Data Loaded'}
            </div>
            <div className="text-xs max-w-sm mb-4">
              {dumps.length === 0 && isReplayReadOnly
                ? 'Memory capture requires an active microVM session. Launch a live detonation to dump and inspect guest RAM, or view a session with saved dumps.'
                : dumps.length === 0 && isLinuxProfile
                ? 'No captured dumps yet. Click "Capture Dump" for QMP physical RAM, or inspect /proc/<pid>/mem from any Process Node to create real .bin snapshots for Temporal Diff.'
                : dumps.length === 0
                ? 'No captured dumps yet. Click "Capture Dump" to snapshot live guest RAM before scanning.'
                : 'Select a captured dump in the toolbar above and click "Run Scan" or open "Temporal Diff (T1 ↔ T2)" to compare snapshots.'}
            </div>
            <button
              id="btn-memory-init-introspection"
              onClick={() => (dumps.length > 0 ? handleRunScan() : handleCaptureDump())}
              disabled={dumps.length === 0 && (isReplayReadOnly || capturing)}
              title={
                dumps.length === 0 && isReplayReadOnly
                  ? 'Live QEMU session required to capture physical RAM dump'
                  : dumps.length === 0
                  ? 'Capture a live guest memory dump via QMP'
                  : 'Scan memory dump with Volatility 3 engine'
              }
              className="px-3 py-1.5 text-xs font-semibold bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/40 rounded cursor-pointer transition-colors flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              <span>
                {dumps.length === 0
                  ? isReplayReadOnly
                    ? 'Live MicroVM Required'
                    : 'Capture Live Dump'
                  : 'Run Scan on Captured Dump'}
              </span>
            </button>
          </div>
        )}

        {/* SECTION 1: MALFIND UNBACKED CODE */}
        {activeSection === 'malfind' && scanResult && (
          <div className="flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <div className="text-xs font-bold text-white flex items-center gap-2">
                <Layers className="w-4 h-4 text-cyan-400" />
                <span>UNBACKED EXECUTABLE VAD REGIONS (MALFIND)</span>
                <span className="text-[10px] text-cyan-400 font-mono">
                  {scanResult.malfind_regions.length} detected
                </span>
              </div>
              <div className="flex items-center gap-1 bg-[#040810] p-0.5 rounded border border-[#143554]">
                <button
                  onClick={() => setMalfindMode('disasm')}
                  className={`px-2 py-0.5 text-[10px] rounded cursor-pointer transition-colors ${
                    malfindMode === 'disasm' ? 'bg-cyan-500/30 text-cyan-300 font-bold' : 'text-slate-400'
                  }`}
                >
                  Disassembly
                </button>
                <button
                  onClick={() => setMalfindMode('hex')}
                  className={`px-2 py-0.5 text-[10px] rounded cursor-pointer transition-colors ${
                    malfindMode === 'hex' ? 'bg-cyan-500/30 text-cyan-300 font-bold' : 'text-slate-400'
                  }`}
                >
                  Hex View
                </button>
              </div>
            </div>

            {scanResult.malfind_regions.length === 0 ? (
              <div className="p-4 bg-[#0a111c] border border-[#143554] rounded text-xs text-slate-400 text-center">
                No unbacked executable memory regions detected. All VAD regions map to valid binary images.
              </div>
            ) : (
              scanResult.malfind_regions.map((region, idx) => (
                <div
                  key={idx}
                  className="bg-[#060c16] border border-[#143554] rounded-lg overflow-hidden flex flex-col"
                >
                  {/* Card Header */}
                  <div className="p-2.5 bg-[#0a1424] border-b border-[#143554] flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2">
                      <span className="font-bold text-white">{region.process_name}</span>
                      <span className="px-1.5 py-0.2 rounded bg-slate-800 text-slate-300 font-mono text-[10px]">
                        PID {region.pid}
                      </span>
                      <span className="px-1.5 py-0.2 rounded bg-red-500/20 text-red-400 border border-red-500/30 font-mono text-[10px]">
                        {region.protection}
                      </span>
                    </div>
                    <div className="flex items-center gap-2 font-mono text-[10.5px]">
                      <span className="text-slate-400">VAD:</span>
                      <span className="text-cyan-400">{region.vad_start} - {region.vad_end}</span>
                      <span className="text-slate-400 ml-2">Entropy:</span>
                      <span className="text-amber-400">{region.entropy.toFixed(2)}</span>
                      <button
                        onClick={() => setInspectingRegion(region)}
                        className="ml-2 px-2 py-0.5 rounded bg-cyan-500/20 hover:bg-cyan-500/35 text-cyan-300 border border-cyan-500/40 text-[10px] font-bold flex items-center gap-1 cursor-pointer transition-colors"
                        title="Open Deep Hex & Disassembly Slide-Over Drawer"
                      >
                        <Eye className="w-3 h-3" />
                        <span>Inspect Hex / Disasm</span>
                      </button>
                    </div>
                  </div>

                  {/* Suspicious Strings */}
                  {region.suspicious_strings && region.suspicious_strings.length > 0 && (
                    <div className="px-3 py-1.5 bg-[#040810] border-b border-[#143554]/60 flex flex-wrap items-center gap-1.5">
                      <span className="text-[10px] text-slate-500 font-mono mr-1">STRINGS:</span>
                      {region.suspicious_strings.map((str, sIdx) => (
                        <span
                          key={sIdx}
                          className="px-1.5 py-0.2 text-[9.5px] font-mono bg-cyan-950/60 border border-cyan-500/30 text-cyan-300 rounded max-w-xs truncate"
                          title={str}
                        >
                          {str}
                        </span>
                      ))}
                    </div>
                  )}

                  {/* Code Viewer (Disassembly vs Hex) */}
                  <div className="p-2.5 bg-[#03060c] font-mono text-[11px] overflow-x-auto max-h-56">
                    {malfindMode === 'disasm' ? (
                      <div className="flex flex-col gap-0.5">
                        {region.disassembly.map((line, lIdx) => (
                          <div key={lIdx} className="hover:bg-cyan-500/10 px-1 rounded flex items-center">
                            <span className="text-slate-400 select-all">{line}</span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <pre className="text-slate-300 select-all leading-relaxed whitespace-pre font-mono text-[10.5px]">
                        {region.hex_dump}
                      </pre>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {/* SECTION 2: HIDDEN DKOM PROCESSES */}
        {activeSection === 'hidden' && scanResult && (
          <div className="flex flex-col gap-3">
            {scanResult.hidden_processes.length > 0 && (
              <div className="p-3 bg-red-950/40 border border-red-500/60 rounded-lg flex items-start gap-2.5">
                <ShieldAlert className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
                <div>
                  <div className="text-xs font-bold text-red-200">
                    DIRECT KERNEL OBJECT MANIPULATION (DKOM) DETECTED
                  </div>
                  <div className="text-[11px] text-red-300/90 mt-0.5">
                    Found {scanResult.hidden_processes.length} process(es) present in physical RAM memory structures that have been actively unlinked from the OS double-linked process list (`ActiveProcessLinks`) to evade task managers and EDR hooks.
                  </div>
                </div>
              </div>
            )}

            <div className="bg-[#060c16] border border-[#143554] rounded-lg overflow-hidden">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="bg-[#0a1424] text-slate-400 font-mono text-[10.5px] border-b border-[#143554]">
                    <th className="p-2">PID</th>
                    <th className="p-2">PPID</th>
                    <th className="p-2">IMAGE NAME</th>
                    <th className="p-2">PHYSICAL OFFSET</th>
                    <th className="p-2">DETECTION METHOD</th>
                    <th className="p-2">FORENSIC DETAILS</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#143554]/40 font-mono text-[11px]">
                  {scanResult.hidden_processes.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="p-4 text-center text-slate-500">
                        No hidden or DKOM-unlinked processes discovered.
                      </td>
                    </tr>
                  ) : (
                    scanResult.hidden_processes.map((proc, idx) => (
                      <tr key={idx} className="hover:bg-red-500/10 transition-colors">
                        <td className="p-2 font-bold text-red-400">{proc.pid}</td>
                        <td className="p-2 text-slate-400">{proc.ppid}</td>
                        <td className="p-2 font-bold text-white">{proc.name}</td>
                        <td className="p-2 text-cyan-400">{proc.offset}</td>
                        <td className="p-2">
                          <span className="px-1.5 py-0.5 bg-red-500/20 text-red-300 rounded border border-red-500/30 text-[9.5px]">
                            {proc.detection_method}
                          </span>
                        </td>
                        <td className="p-2 text-slate-300 font-sans text-[11px]">{proc.details}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* SECTION 3: SOCKETS & SSDT HOOKS */}
        {activeSection === 'network' && scanResult && (
          <div className="flex flex-col gap-4">
            {/* Sockets Table */}
            <div>
              <div className="text-xs font-bold text-white flex items-center gap-2 mb-2">
                <Network className="w-4 h-4 text-cyan-400" />
                <span>CARVED NETWORK CONNECTIONS (NETSCAN)</span>
              </div>
              <div className="bg-[#060c16] border border-[#143554] rounded-lg overflow-hidden">
                <table className="w-full text-left text-xs border-collapse font-mono text-[11px]">
                  <thead>
                    <tr className="bg-[#0a1424] text-slate-400 text-[10px] border-b border-[#143554]">
                      <th className="p-2">PROTO</th>
                      <th className="p-2">LOCAL ADDRESS</th>
                      <th className="p-2">REMOTE ADDRESS</th>
                      <th className="p-2">STATE</th>
                      <th className="p-2">OWNER PID</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#143554]/40">
                    {scanResult.network_sockets.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="p-3 text-center text-slate-500">
                          No active socket structures carved from dump.
                        </td>
                      </tr>
                    ) : (
                      scanResult.network_sockets.map((sock, sIdx) => (
                        <tr key={sIdx} className="hover:bg-cyan-500/5">
                          <td className="p-2 font-bold text-cyan-400">{sock.protocol}</td>
                          <td className="p-2 text-slate-300">{sock.local_addr}:{sock.local_port}</td>
                          <td className="p-2 font-bold text-amber-400">{sock.foreign_addr}:{sock.foreign_port}</td>
                          <td className="p-2 text-emerald-400">{sock.state}</td>
                          <td className="p-2 text-slate-400">{sock.process_name} ({sock.pid})</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* SSDT Table */}
            <div>
              <div className="text-xs font-bold text-white flex items-center gap-2 mb-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <span>SYSTEM SERVICE DESCRIPTOR TABLE (SSDT) HOOKS</span>
              </div>
              <div className="bg-[#060c16] border border-[#143554] rounded-lg overflow-hidden">
                <table className="w-full text-left text-xs border-collapse font-mono text-[11px]">
                  <thead>
                    <tr className="bg-[#0a1424] text-slate-400 text-[10px] border-b border-[#143554]">
                      <th className="p-2">INDEX</th>
                      <th className="p-2">SYSCALL SYMBOL</th>
                      <th className="p-2">ORIGINAL ADDR</th>
                      <th className="p-2">HOOKED ADDR</th>
                      <th className="p-2">MODULE OWNER</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#143554]/40">
                    {scanResult.ssdt_hooks.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="p-3 text-center text-slate-500">
                          All SSDT syscall vectors resolve cleanly within ntoskrnl text bounds.
                        </td>
                      </tr>
                    ) : (
                      scanResult.ssdt_hooks.map((h, hIdx) => (
                        <tr key={hIdx} className="hover:bg-red-500/10">
                          <td className="p-2 text-slate-400">#{h.table_index}</td>
                          <td className="p-2 font-bold text-white">{h.symbol}</td>
                          <td className="p-2 text-slate-400">{h.original_addr}</td>
                          <td className="p-2 font-bold text-red-400">{h.hooked_addr}</td>
                          <td className="p-2">
                            <span className="px-1.5 py-0.5 bg-red-500/20 text-red-300 rounded border border-red-500/30 text-[9.5px]">
                              {h.module_owner}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* SECTION 4: TEMPORAL MEMORY DIFF */}
        {activeSection === 'diff' && (
          <div className="flex flex-col gap-3">
            {/* Diff Selector Bar */}
            <div className="p-3 bg-[#0a1424] border border-[#143554] rounded-lg flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex flex-wrap items-center gap-2 min-w-0 flex-1">
                <div className="flex items-center gap-1.5 min-w-0">
                  <span className="text-slate-400 font-mono shrink-0">T1:</span>
                  <select
                    id="select-memory-diff-t1"
                    value={diffT1}
                    onChange={(e) => setDiffT1(e.target.value)}
                    className="bg-[#050B14] border border-[#143554] text-cyan-400 text-xs font-mono rounded px-2 py-1 outline-none max-w-[210px] min-w-0 truncate"
                  >
                    {dumps.map((d) => {
                      const ref = d.relative_path || d.filename;
                      return (
                        <option key={ref} value={ref}>{ref}</option>
                      );
                    })}
                  </select>
                </div>
                <div className="flex items-center gap-1.5 min-w-0">
                  <span className="text-slate-400 font-mono shrink-0">T2:</span>
                  <select
                    id="select-memory-diff-t2"
                    value={diffT2}
                    onChange={(e) => setDiffT2(e.target.value)}
                    className="bg-[#050B14] border border-[#143554] text-cyan-400 text-xs font-mono rounded px-2 py-1 outline-none max-w-[210px] min-w-0 truncate"
                  >
                    {dumps.map((d) => {
                      const ref = d.relative_path || d.filename;
                      return (
                        <option key={ref} value={ref}>{ref}</option>
                      );
                    })}
                  </select>
                </div>
              </div>

              <button
                onClick={handleRunDiff}
                disabled={diffing || !diffT1 || !diffT2}
                className="flex items-center gap-1.5 px-3 py-1 font-semibold bg-purple-500/20 hover:bg-purple-500/30 text-purple-300 border border-purple-500/40 rounded cursor-pointer transition-colors disabled:opacity-50"
              >
                {diffing ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <GitCompare className="w-3.5 h-3.5" />
                )}
                <span>Compare Memory Snapshots</span>
              </button>
            </div>

            {/* Diff Report Content */}
            {diffReport ? (
              <div className="flex flex-col gap-3">
                {/* Metric Summary Cards */}
                <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
                  <div className="p-2.5 bg-[#060c16] border border-[#143554] rounded">
                    <div className="text-[10px] text-slate-400 font-mono">NEW ALLOCATIONS</div>
                    <div className="text-lg font-bold text-cyan-400 font-mono mt-0.5">
                      {diffReport.new_allocations_count}
                    </div>
                  </div>
                  <div className="p-2.5 bg-[#060c16] border border-[#143554] rounded">
                    <div className="text-[10px] text-slate-400 font-mono">MODIFIED CODE</div>
                    <div className="text-lg font-bold text-amber-400 font-mono mt-0.5">
                      {diffReport.modified_code_count}
                    </div>
                  </div>
                  <div className="p-2.5 bg-[#060c16] border border-[#143554] rounded">
                    <div className="text-[10px] text-slate-400 font-mono">INJECTED RWX PAGES</div>
                    <div className="text-lg font-bold text-red-400 font-mono mt-0.5">
                      {diffReport.injected_rwx_count}
                    </div>
                  </div>
                  <div className="p-2.5 bg-[#060c16] border border-[#143554] rounded">
                    <div className="text-[10px] text-slate-400 font-mono">ENTROPY SURGES (&gt;1.5)</div>
                    <div className="text-lg font-bold text-purple-400 font-mono mt-0.5">
                      {diffReport.entropy_surges_count}
                    </div>
                  </div>
                </div>

                {/* Verdict Impact Banner */}
                <div className="p-2.5 bg-[#0a1424] border border-[#143554] rounded flex items-center justify-between text-xs">
                  <div className="flex items-center gap-2">
                    <span className="text-slate-400 font-mono">FORENSIC VERDICT IMPACT:</span>
                    <span
                      className={`px-2 py-0.5 rounded font-bold font-mono text-[11px] ${
                        diffReport.verdict_impact.includes('UNPACKING')
                          ? 'bg-purple-500/20 text-purple-300 border border-purple-500/40'
                          : diffReport.verdict_impact.includes('INJECTION')
                          ? 'bg-red-500/20 text-red-300 border border-red-500/40'
                          : 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                      }`}
                    >
                      {diffReport.verdict_impact}
                    </span>
                  </div>
                  <div className="text-[10px] text-slate-400 font-mono">
                    Time Delta: {diffReport.time_delta_sec}s
                  </div>
                </div>

                {/* Detailed Diff List */}
                <div className="flex flex-col gap-1.5">
                  {diffReport.diff_items.map((item, idx) => (
                    <div
                      key={idx}
                      className="p-2 bg-[#060c16] border border-[#143554] rounded flex items-start justify-between text-xs font-mono"
                    >
                      <div className="flex flex-col gap-0.5">
                        <div className="flex items-center gap-2">
                          <span
                            className={`px-1.5 py-0.2 rounded text-[9.5px] font-bold ${
                              item.change_type === 'entropy_surge'
                                ? 'bg-purple-500/20 text-purple-300 border border-purple-500/40'
                                : item.change_type === 'injected_rwx'
                                ? 'bg-red-500/20 text-red-300 border border-red-500/40'
                                : 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                            }`}
                          >
                            {item.change_type.toUpperCase()}
                          </span>
                          <span className="text-white font-bold">{item.address}</span>
                          <span className="text-slate-400 text-[10px]">({item.size_bytes} bytes)</span>
                        </div>
                        <div className="text-slate-300 font-sans text-[11px] mt-0.5">
                          {item.details}
                        </div>
                      </div>
                      {item.entropy_delta !== 0 && (
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 text-amber-300 text-[10px] font-mono shrink-0 ml-2">
                          ΔH: {item.entropy_delta > 0 ? `+${item.entropy_delta}` : item.entropy_delta}
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className="p-6 bg-[#0a111c] border border-[#143554] rounded text-center text-slate-500 text-xs">
                Select two captured memory dumps above and click &quot;Compare Memory Snapshots&quot; to execute temporal segment diffing.
              </div>
            )}
          </div>
        )}
      </div>

      {/* Slide-over Malfind Hex & Disassembly Inspector Drawer */}
      {inspectingRegion && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm animate-in fade-in duration-150"
          onClick={() => setInspectingRegion(null)}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-2xl h-full bg-[#071320] border-l border-[#143554] shadow-2xl flex flex-col font-mono text-xs select-none"
          >
            {/* Drawer Header */}
            <div className="h-14 bg-[#050e18] border-b border-[#143554] px-4 flex items-center justify-between shrink-0">
              <div className="flex items-center gap-3">
                <div className="p-1.5 rounded bg-red-950/80 border border-red-500/40 text-red-400">
                  <Binary className="w-5 h-5" />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-bold text-white text-sm">{inspectingRegion.process_name}</span>
                    <span className="px-1.5 py-0.2 rounded bg-slate-800 text-slate-300 text-[10px]">
                      PID {inspectingRegion.pid}
                    </span>
                    <span className="px-1.5 py-0.2 rounded bg-red-500/20 text-red-400 border border-red-500/30 font-bold text-[10px]">
                      {inspectingRegion.protection}
                    </span>
                  </div>
                  <div className="text-[11px] text-cyan-400 flex items-center gap-2 mt-0.5">
                    <span>VAD: {inspectingRegion.vad_start} - {inspectingRegion.vad_end}</span>
                    <span className="text-slate-500">•</span>
                    <span className="text-amber-400">Entropy: {inspectingRegion.entropy.toFixed(2)} / 8.0</span>
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  onClick={() => {
                    sendPayloadToCyberChef(inspectingRegion.hex_dump);
                    navigate('/tools/cyberchef');
                  }}
                  className="px-2.5 py-1 rounded bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30 text-[11px] font-bold flex items-center gap-1 cursor-pointer transition-colors"
                  title="Forward extracted raw hex/shellcode to CyberChef Studio"
                >
                  <span>🍳 Send to CyberChef</span>
                </button>
                <button
                  onClick={() => setInspectingRegion(null)}
                  className="text-slate-400 hover:text-white p-1 rounded hover:bg-slate-800 cursor-pointer text-sm"
                  title="Close Inspector (Esc)"
                >
                  ✕
                </button>
              </div>
            </div>

            {/* Sub-header Tabs & Quick Actions */}
            <div className="h-10 bg-[#040c14] border-b border-[#143554] px-4 flex items-center justify-between shrink-0">
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setDrawerTab('hex')}
                  className={`px-3 py-1 rounded text-xs font-bold cursor-pointer transition-colors ${
                    drawerTab === 'hex'
                      ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Hex Dump (16 B/line)
                </button>
                <button
                  onClick={() => setDrawerTab('disasm')}
                  className={`px-3 py-1 rounded text-xs font-bold cursor-pointer transition-colors ${
                    drawerTab === 'disasm'
                      ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  x86/x64 Disassembly ({inspectingRegion.disassembly.length})
                </button>
              </div>

              <div className="flex items-center gap-2">
                {drawerTab === 'hex' ? (
                  <button
                    onClick={() => {
                      navigator.clipboard.writeText(inspectingRegion.hex_dump);
                      setCopiedType('hex');
                      setTimeout(() => setCopiedType(null), 2000);
                    }}
                    className="flex items-center gap-1 text-[11px] text-slate-400 hover:text-cyan-300 cursor-pointer"
                  >
                    {copiedType === 'hex' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedType === 'hex' ? 'Copied' : 'Copy Hex'}</span>
                  </button>
                ) : (
                  <button
                    onClick={() => {
                      navigator.clipboard.writeText(inspectingRegion.disassembly.join('\n'));
                      setCopiedType('disasm');
                      setTimeout(() => setCopiedType(null), 2000);
                    }}
                    className="flex items-center gap-1 text-[11px] text-slate-400 hover:text-cyan-300 cursor-pointer"
                  >
                    {copiedType === 'disasm' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedType === 'disasm' ? 'Copied' : 'Copy Disassembly'}</span>
                  </button>
                )}
              </div>
            </div>

            {/* Suspicious Strings Bar */}
            {inspectingRegion.suspicious_strings && inspectingRegion.suspicious_strings.length > 0 && (
              <div className="p-2.5 bg-[#030911] border-b border-[#143554] flex flex-wrap items-center gap-1.5 shrink-0">
                <span className="text-[10px] text-slate-500 font-mono">CARVED STRINGS:</span>
                {inspectingRegion.suspicious_strings.map((str, sIdx) => (
                  <span
                    key={sIdx}
                    className="px-2 py-0.5 text-[10px] font-mono bg-cyan-950/80 border border-cyan-500/40 text-cyan-200 rounded"
                  >
                    {str}
                  </span>
                ))}
              </div>
            )}

            {/* Drawer Body */}
            <div className="flex-1 overflow-y-auto p-4 bg-[#03060c]">
              {drawerTab === 'hex' ? (
                <pre className="text-slate-200 select-all leading-relaxed whitespace-pre font-mono text-[11px]">
                  {inspectingRegion.hex_dump}
                </pre>
              ) : (
                <div className="flex flex-col divide-y divide-slate-800/40">
                  {inspectingRegion.disassembly.map((line, lIdx) => (
                    <div
                      key={lIdx}
                      className="py-1 px-2 font-mono text-xs flex items-center justify-between hover:bg-cyan-500/10 rounded transition-colors group"
                    >
                      <span className="text-slate-300 select-all group-hover:text-cyan-200">{line}</span>
                      <span className="text-[10px] text-slate-600 font-mono">0x{(lIdx * 4).toString(16).padStart(2, '0')}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
