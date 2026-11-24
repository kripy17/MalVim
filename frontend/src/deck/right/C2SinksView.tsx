import React, { useState, useEffect } from 'react';
import {
  Radio,
  ShieldAlert,
  Terminal,
  Activity,
  Plus,
  Trash2,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Key,
  FileCode,
  Zap,
  Globe,
  Layers,
  ChevronRight,
  Database,
  Lock,
} from 'lucide-react';
import { AnalysisEvent, NetworkSinkEntry } from '../../types/telemetry';

interface C2SinksViewProps {
  sessionId?: string;
  networkSinks?: NetworkSinkEntry[];
  events?: AnalysisEvent[];
}

interface C2Rule {
  id: string;
  name: string;
  protocol: string;
  method: string;
  path_pattern: string;
  status_code: number;
  response_headers: Record<string, string>;
  response_body: string;
  is_base64: boolean;
  delay_ms: number;
  enabled: boolean;
  hit_count: number;
}

interface C2Activity {
  id: string;
  timestamp_iso: string;
  relative_sec: number;
  protocol: string;
  method: string;
  path: string;
  client_ip: string;
  matched_rule_id: string;
  matched_rule_name: string;
  status_code: number;
  bytes_sent: number;
  request_snippet?: string;
}

interface SinksSummary {
  session_id: string;
  fake_services: {
    smtp_messages?: number;
    irc_messages?: number;
    captured_credentials?: Array<{
      protocol: string;
      username: string;
      password?: string;
      client_ip: string;
      timestamp_iso: string;
      target_host?: string;
    }>;
    captured_files?: Array<{
      filename: string;
      defanged_name: string;
      protocol: string;
      size_bytes: number;
      sha256: string;
      client_ip: string;
    }>;
    captured_ntlm?: Array<{
      client_ip: string;
      ntlm_msg_type: number;
      raw_hex: string;
      timestamp_iso: string;
    }>;
    ports?: Record<string, number>;
  };
  c2_fingerprints: Array<{
    framework: string;
    confidence: number;
    technique_id: string;
    matched_indicators: string[];
    details: Record<string, any>;
  }>;
  c2_rules_count: number;
  c2_activity_count: number;
  dns_tunneling_count: number;
  dns_tunneling_history: Array<{
    domain: string;
    suspicious_label: string;
    entropy: number;
    encoding: string;
    decoded_preview?: string;
    simulated_task?: string;
  }>;
}

export const C2SinksView: React.FC<C2SinksViewProps> = ({ sessionId, networkSinks, events }) => {
  const [activeSubTab, setActiveSubTab] = useState<'listeners' | 'rules' | 'activity' | 'fingerprints' | 'ghost_c2'>('listeners');
  const [sinksSummary, setSinksSummary] = useState<SinksSummary | null>(null);
  const [rules, setRules] = useState<C2Rule[]>([]);
  const [activity, setActivity] = useState<C2Activity[]>([]);
  const [templates, setTemplates] = useState<Record<string, any>>({});
  const [ghostC2, setGhostC2] = useState<{ active: boolean; sinkholed_count: number; sinkholed_indicators: string[]; rules_count: number } | null>(null);
  const [sinkholeIndicator, setSinkholeIndicator] = useState('');
  const [mockBody, setMockBody] = useState('{"status":"active","cmd":"sleep 60"}');
  const [mockStatusCode, setMockStatusCode] = useState(200);
  const [mockContentType, setMockContentType] = useState('application/json');
  const [mockStreamId, setMockStreamId] = useState('');
  const [loading, setLoading] = useState(false);
  const [showAddModal, setShowAddModal] = useState(false);
  const [ghostToast, setGhostToast] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setGhostToast(msg);
    setTimeout(() => setGhostToast(null), 3000);
  };

  // New Rule Form State
  const [formName, setFormName] = useState('');
  const [formProto, setFormProto] = useState('http');
  const [formMethod, setFormMethod] = useState('*');
  const [formPath, setFormPath] = useState('^/.*$');
  const [formStatus, setFormStatus] = useState(200);
  const [formBody, setFormBody] = useState('{"status":"ok","sink":"malvim"}');
  const [formIsB64, setFormIsB64] = useState(false);
  const [formDelay, setFormDelay] = useState(0);

  const fetchC2Data = async () => {
    if (!sessionId) return;
    setLoading(true);
    try {
      const [sinksRes, rulesRes, actRes, tplRes, ghostRes] = await Promise.all([
        fetch(`/api/v1/sessions/${sessionId}/c2/sinks`).then((r) => (r.ok ? r.json() : null)),
        fetch(`/api/v1/sessions/${sessionId}/c2/rules`).then((r) => (r.ok ? r.json() : null)),
        fetch(`/api/v1/sessions/${sessionId}/c2/activity`).then((r) => (r.ok ? r.json() : null)),
        fetch(`/api/v1/sessions/${sessionId}/c2/templates`).then((r) => (r.ok ? r.json() : null)),
        fetch(`/api/v1/sessions/${sessionId}/network/ghost_c2`).then((r) => (r.ok ? r.json() : null)),
      ]);

      if (sinksRes) setSinksSummary(sinksRes);
      if (rulesRes && rulesRes.rules) setRules(rulesRes.rules);
      if (actRes && actRes.activity) setActivity(actRes.activity);
      if (tplRes && tplRes.templates) setTemplates(tplRes.templates);
      if (ghostRes) setGhostC2(ghostRes);
    } catch (err) {
      console.error('Failed fetching C2 sink data:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleSinkholeAction = async (targetIndicator?: string, action: 'sinkhole' | 'release' = 'sinkhole') => {
    const indicator = targetIndicator || sinkholeIndicator.trim();
    if (!indicator || !sessionId) return;
    try {
      const res = await fetch(`/api/v1/sessions/${sessionId}/network/sinkhole`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ indicator, action }),
      });
      if (res.ok) {
        showToast(`🔀 ${action === 'sinkhole' ? 'Sinkholed' : 'Released'} ${indicator}`);
        setSinkholeIndicator('');
        fetchC2Data();
      } else {
        showToast(`Failed to ${action} indicator`);
      }
    } catch {
      showToast('Error modifying sinkhole indicator');
    }
  };

  const handleSendMockResponse = async () => {
    if (!sessionId) return;
    try {
      const res = await fetch(`/api/v1/sessions/${sessionId}/network/mock_response`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          stream_id: mockStreamId || 'stream_custom',
          body_text: mockBody,
          content_type: mockContentType,
          status_code: mockStatusCode,
          delay_ms: 0,
        }),
      });
      if (res.ok) {
        showToast('🚀 Mock C2 response dispatched to socket');
        fetchC2Data();
      } else {
        showToast('Failed to queue mock response');
      }
    } catch {
      showToast('Error sending mock response');
    }
  };

  useEffect(() => {
    fetchC2Data();
    const interval = setInterval(fetchC2Data, 3000);
    return () => clearInterval(interval);
  }, [sessionId]);

  const handleApplyTemplate = async (templateKey: string) => {
    if (!sessionId || !templates[templateKey]) return;
    const tpl = templates[templateKey];
    const newRule = {
      id: `${templateKey}_${Date.now().toString().slice(-4)}`,
      name: tpl.name,
      protocol: tpl.protocol || 'http',
      method: tpl.method || '*',
      path_pattern: tpl.path_pattern || '^/.*$',
      status_code: tpl.status_code || 200,
      response_headers: tpl.response_headers || { 'Content-Type': 'application/json' },
      response_body: tpl.response_body || '{"status":"ok"}',
      is_base64: Boolean(tpl.is_base64),
      delay_ms: tpl.delay_ms || 0,
      enabled: true,
    };

    try {
      const res = await fetch(`/api/v1/sessions/${sessionId}/c2/rules`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(newRule),
      });
      if (res.ok) {
        fetchC2Data();
        setActiveSubTab('rules');
      }
    } catch (err) {
      console.error('Failed adding template rule:', err);
    }
  };

  const handleToggleRule = async (rule: C2Rule) => {
    if (!sessionId) return;
    const updated = { ...rule, enabled: !rule.enabled };
    try {
      const res = await fetch(`/api/v1/sessions/${sessionId}/c2/rules`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(updated),
      });
      if (res.ok) fetchC2Data();
    } catch (err) {
      console.error('Failed toggling rule:', err);
    }
  };

  const handleDeleteRule = async (ruleId: string) => {
    if (!sessionId) return;
    try {
      const res = await fetch(`/api/v1/sessions/${sessionId}/c2/rules/${ruleId}`, {
        method: 'DELETE',
      });
      if (res.ok) fetchC2Data();
    } catch (err) {
      console.error('Failed deleting rule:', err);
    }
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sessionId) return;
    const customRule = {
      id: `rule_${Date.now().toString().slice(-6)}`,
      name: formName || 'Custom C2 Rule',
      protocol: formProto,
      method: formMethod,
      path_pattern: formPath,
      status_code: Number(formStatus),
      response_headers: { 'Content-Type': formIsB64 ? 'application/octet-stream' : 'application/json' },
      response_body: formBody,
      is_base64: formIsB64,
      delay_ms: Number(formDelay),
      enabled: true,
    };

    try {
      const res = await fetch(`/api/v1/sessions/${sessionId}/c2/rules`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(customRule),
      });
      if (res.ok) {
        setShowAddModal(false);
        fetchC2Data();
        setActiveSubTab('rules');
      }
    } catch (err) {
      console.error('Failed creating rule:', err);
    }
  };

  const capturedCreds = sinksSummary?.fake_services?.captured_credentials || [];
  const capturedFiles = sinksSummary?.fake_services?.captured_files || [];
  const capturedNtlm = sinksSummary?.fake_services?.captured_ntlm || [];
  const fingerprints = sinksSummary?.c2_fingerprints || [];
  const dnsTunnelHistory = sinksSummary?.dns_tunneling_history || [];
  const ports = sinksSummary?.fake_services?.ports || {};

  return (
    <div className="flex flex-col h-full overflow-hidden bg-[#080C14] text-slate-200">
      {/* Top Protocol Status Bar */}
      <div className="px-3 py-2 border-b border-slate-800/80 bg-[#0c121e] flex items-center justify-between shrink-0">
        <div className="flex items-center gap-2">
          <Radio className="w-4 h-4 text-cyan-400 animate-pulse" />
          <span className="text-xs font-semibold tracking-wider uppercase text-cyan-400">
            Adversary C2 Sinks & Protocol Simulation
          </span>
          <span className="text-[10px] px-1.5 py-0.5 rounded bg-cyan-950/80 text-cyan-300 border border-cyan-800/50">
            Air-Gapped Rootless
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={fetchC2Data}
            className="p-1 rounded text-slate-400 hover:text-cyan-400 hover:bg-slate-800 transition-colors"
            title="Refresh C2 Status"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Sub-Navigation Tabs */}
      <div className="flex items-center gap-1 px-3 py-1.5 bg-[#0a0f1a] border-b border-slate-800/60 text-xs shrink-0 select-none">
        <button
          onClick={() => setActiveSubTab('listeners')}
          className={`px-2.5 py-1 rounded transition-colors flex items-center gap-1.5 ${
            activeSubTab === 'listeners'
              ? 'bg-cyan-950 text-cyan-300 font-medium border border-cyan-700/50'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
          }`}
        >
          <Layers className="w-3.5 h-3.5" />
          <span>Protocol Listeners & Exfil</span>
          {(capturedCreds.length > 0 || capturedFiles.length > 0) && (
            <span className="px-1 py-0.2 rounded text-[10px] bg-red-950 text-red-300 border border-red-800">
              {capturedCreds.length + capturedFiles.length}
            </span>
          )}
        </button>

        <button
          onClick={() => setActiveSubTab('fingerprints')}
          className={`px-2.5 py-1 rounded transition-colors flex items-center gap-1.5 ${
            activeSubTab === 'fingerprints'
              ? 'bg-cyan-950 text-cyan-300 font-medium border border-cyan-700/50'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
          }`}
        >
          <ShieldAlert className="w-3.5 h-3.5" />
          <span>C2 Fingerprints</span>
          {fingerprints.length > 0 && (
            <span className="px-1 py-0.2 rounded text-[10px] bg-amber-950 text-amber-300 border border-amber-800">
              {fingerprints.length}
            </span>
          )}
        </button>

        <button
          onClick={() => setActiveSubTab('rules')}
          className={`px-2.5 py-1 rounded transition-colors flex items-center gap-1.5 ${
            activeSubTab === 'rules'
              ? 'bg-cyan-950 text-cyan-300 font-medium border border-cyan-700/50'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
          }`}
        >
          <Terminal className="w-3.5 h-3.5" />
          <span>Scriptable C2 Rules ({rules.length})</span>
        </button>

        <button
          onClick={() => setActiveSubTab('activity')}
          className={`px-2.5 py-1 rounded transition-colors flex items-center gap-1.5 ${
            activeSubTab === 'activity'
              ? 'bg-cyan-950 text-cyan-300 font-medium border border-cyan-700/50'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50'
          }`}
        >
          <Activity className="w-3.5 h-3.5" />
          <span>Intercepted C2 Log ({activity.length})</span>
        </button>

        <button
          id="tab-sub-ghost-c2"
          onClick={() => setActiveSubTab('ghost_c2')}
          className={`px-2.5 py-1 rounded transition-colors flex items-center gap-1.5 ${
            activeSubTab === 'ghost_c2'
              ? 'bg-amber-950 text-amber-300 font-medium border border-amber-700/50'
              : 'text-amber-400/80 hover:text-amber-200 hover:bg-slate-800/50'
          }`}
        >
          <span>👻</span>
          <span>Ghost C2 Mirage Engine</span>
          {ghostC2 && ghostC2.sinkholed_count > 0 && (
            <span className="px-1 py-0.2 rounded text-[10px] bg-amber-900 text-amber-200 border border-amber-600">
              {ghostC2.sinkholed_count}
            </span>
          )}
        </button>
      </div>

      {/* Main Panel Content */}
      <div className="flex-1 overflow-y-auto p-3 space-y-4">
        {/* SUBTAB 1: PROTOCOL LISTENERS & EXFIL */}
        {activeSubTab === 'listeners' && (
          <div className="space-y-4">
            {/* Listeners Grid */}
            <div>
              <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-2 flex items-center gap-1.5">
                <Globe className="w-3.5 h-3.5 text-cyan-400" />
                Active Hypervisor Port Sinks (QEMU Guestfwd 192.168.100.2)
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-2">
                {[
                  { name: 'SMTP', port: ports.smtp || 25, guestPort: 25, desc: 'Stealer Mail Exfil', tech: 'T1048.003' },
                  { name: 'IRC', port: ports.irc || 6667, guestPort: 6667, desc: 'Botnet Channel', tech: 'T1071.001' },
                  { name: 'FTP', port: ports.ftp || 21, guestPort: 21, desc: 'File Upload Sink', tech: 'T1048.003' },
                  { name: 'SMB', port: ports.smb || 445, guestPort: 445, desc: 'NTLMSSP Negotiate', tech: 'T1187' },
                  { name: 'DNS / DoH', port: 53, guestPort: 53, desc: 'Wildcard + Tunnel Sink', tech: 'T1071.004' },
                  { name: 'Tor SOCKS5', port: 9050, guestPort: 9050, desc: '.onion Route Intercept', tech: 'T1090.003' },
                ].map((s) => (
                  <div key={s.name} className="p-2.5 rounded bg-[#0e1626] border border-slate-800/80 flex flex-col gap-1">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-cyan-300 text-xs">{s.name}</span>
                      <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" title="Active Listener" />
                    </div>
                    <div className="text-[11px] text-slate-400 flex items-center justify-between">
                      <span>Port {s.guestPort}</span>
                      <span className="text-[9px] px-1 py-0.2 rounded bg-slate-800 text-slate-300 font-mono">
                        {s.tech}
                      </span>
                    </div>
                    <div className="text-[10px] text-slate-400 truncate mt-0.5">{s.desc}</div>
                  </div>
                ))}
              </div>
            </div>

            {/* Captured Credentials Table */}
            <div className="rounded border border-slate-800/80 bg-[#0c121e] overflow-hidden">
              <div className="px-3 py-2 bg-[#0e1626] border-b border-slate-800 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Key className="w-4 h-4 text-amber-400" />
                  <span className="text-xs font-semibold text-slate-200">Captured Stealer Credentials ({capturedCreds.length})</span>
                </div>
                <span className="text-[10px] font-mono text-amber-400 bg-amber-950/80 px-1.5 py-0.5 rounded border border-amber-800/60">
                  T1552 / T1048
                </span>
              </div>
              {capturedCreds.length === 0 ? (
                <div className="p-4 text-center text-xs text-slate-400 italic">
                  No credentials captured yet. Outbound SMTP/FTP/SMB authentication requests will be automatically recorded here.
                </div>
              ) : (
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#090e17] text-slate-400 border-b border-slate-800/60">
                    <tr>
                      <th className="py-1.5 px-3">Protocol</th>
                      <th className="py-1.5 px-3">Username</th>
                      <th className="py-1.5 px-3">Password / Hash</th>
                      <th className="py-1.5 px-3">Client IP</th>
                      <th className="py-1.5 px-3">Time</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/50">
                    {capturedCreds.map((c, i) => (
                      <tr key={i} className="hover:bg-slate-800/30 font-mono">
                        <td className="py-1.5 px-3 text-cyan-400 font-semibold">{c.protocol}</td>
                        <td className="py-1.5 px-3 text-amber-300">{c.username}</td>
                        <td className="py-1.5 px-3 text-red-400 bg-red-950/20">{c.password || '[NTLM Challenge/Resp]'}</td>
                        <td className="py-1.5 px-3 text-slate-400">{c.client_ip}</td>
                        <td className="py-1.5 px-3 text-slate-400 text-[11px]">{c.timestamp_iso.slice(11, 19)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            {/* Captured Exfiltrated Files */}
            <div className="rounded border border-slate-800/80 bg-[#0c121e] overflow-hidden">
              <div className="px-3 py-2 bg-[#0e1626] border-b border-slate-800 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <FileCode className="w-4 h-4 text-cyan-400" />
                  <span className="text-xs font-semibold text-slate-200">
                    Intercepted Uploads & Attachments ({capturedFiles.length})
                  </span>
                </div>
                <span className="text-[10px] font-mono text-cyan-400 bg-cyan-950/80 px-1.5 py-0.5 rounded border border-cyan-800/60">
                  T1048.003
                </span>
              </div>
              {capturedFiles.length === 0 ? (
                <div className="p-4 text-center text-xs text-slate-400 italic">
                  No files intercepted yet. FTP STOR payloads and SMTP email attachments are automatically defanged (0644 .malware).
                </div>
              ) : (
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#090e17] text-slate-400 border-b border-slate-800/60">
                    <tr>
                      <th className="py-1.5 px-3">Original File</th>
                      <th className="py-1.5 px-3">Defanged Artifact</th>
                      <th className="py-1.5 px-3">Protocol</th>
                      <th className="py-1.5 px-3">Size</th>
                      <th className="py-1.5 px-3">SHA256</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/50">
                    {capturedFiles.map((f, i) => (
                      <tr key={i} className="hover:bg-slate-800/30 font-mono">
                        <td className="py-1.5 px-3 text-slate-200">{f.filename}</td>
                        <td className="py-1.5 px-3 text-amber-400">{f.defanged_name}</td>
                        <td className="py-1.5 px-3 text-cyan-400">{f.protocol}</td>
                        <td className="py-1.5 px-3 text-slate-400">{f.size_bytes} B</td>
                        <td className="py-1.5 px-3 text-slate-400 text-[10px] truncate max-w-[140px]">{f.sha256}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            {/* DNS Tunneling Inspector */}
            {dnsTunnelHistory.length > 0 && (
              <div className="rounded border border-purple-900/50 bg-[#0e101f] overflow-hidden">
                <div className="px-3 py-2 bg-[#14142b] border-b border-purple-900/60 flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Zap className="w-4 h-4 text-purple-400" />
                    <span className="text-xs font-semibold text-purple-200">
                      DNS Tunneling Channel Activity ({dnsTunnelHistory.length})
                    </span>
                  </div>
                  <span className="text-[10px] font-mono text-purple-300 bg-purple-950 px-1.5 py-0.5 rounded border border-purple-700/60">
                    T1071.004 / T1048.003
                  </span>
                </div>
                <div className="divide-y divide-purple-950/60">
                  {dnsTunnelHistory.map((d, i) => (
                    <div key={i} className="p-2.5 text-xs font-mono space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="text-purple-300 font-semibold">{d.domain}</span>
                        <div className="flex items-center gap-2">
                          <span className="text-[10px] px-1 py-0.5 rounded bg-purple-900/50 text-purple-200">
                            {d.encoding.toUpperCase()}
                          </span>
                          <span className="text-[10px] text-slate-400">Entropy: {d.entropy}</span>
                        </div>
                      </div>
                      {d.decoded_preview && (
                        <div className="text-[11px] text-slate-300 bg-slate-900/60 p-1.5 rounded border border-slate-800">
                          <span className="text-slate-400 select-none">Decoded: </span>
                          <span className="text-emerald-400">{d.decoded_preview}</span>
                        </div>
                      )}
                      {d.simulated_task && (
                        <div className="text-[10px] text-cyan-400">
                          Dispatched Simulated Downstream Task: <span className="text-cyan-200 font-bold">{d.simulated_task}</span>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {/* SUBTAB 2: C2 FINGERPRINTS */}
        {activeSubTab === 'fingerprints' && (
          <div className="space-y-3">
            <div className="text-xs text-slate-400">
              Heuristic identification of commercial, open-source, and APT C2 framework beacons.
            </div>

            {fingerprints.length === 0 ? (
              <div className="p-8 text-center rounded border border-dashed border-slate-800 bg-[#0c121e]">
                <ShieldAlert className="w-8 h-8 text-slate-600 mx-auto mb-2" />
                <div className="text-xs font-semibold text-slate-300">No Matched C2 Framework Fingerprints</div>
                <div className="text-[11px] text-slate-400 mt-1 max-w-sm mx-auto">
                  Outbound traffic does not match known Cobalt Strike, Havoc, Meterpreter, Sliver, or Mythic signatures. Raw TCP and HTTP requests remain captured.
                </div>
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {fingerprints.map((fp, i) => (
                  <div key={i} className="p-3 rounded border border-amber-800/60 bg-[#121622] space-y-2">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <ShieldAlert className="w-4 h-4 text-amber-400" />
                        <span className="font-bold text-slate-100 text-sm">{fp.framework}</span>
                      </div>
                      <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-amber-950 text-amber-300 border border-amber-700/60">
                        {Math.round(fp.confidence * 100)}% Confidence
                      </span>
                    </div>

                    <div className="text-xs text-cyan-400 font-mono">MITRE ATT&CK: {fp.technique_id}</div>

                    <div className="space-y-1">
                      <div className="text-[11px] text-slate-400 uppercase font-semibold">Matched Indicators:</div>
                      <ul className="text-xs space-y-0.5 list-disc list-inside text-slate-300">
                        {fp.matched_indicators.map((ind, j) => (
                          <li key={j} className="truncate">{ind}</li>
                        ))}
                      </ul>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* SUBTAB 3: SCRIPTABLE C2 RULES */}
        {activeSubTab === 'rules' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <div className="text-xs text-slate-400">
                Rule engine returning custom payloads, stagers, and beacon sleep commands to the guest.
              </div>
              <div className="flex items-center gap-2">
                {/* Templates Quick Load Dropdown */}
                <div className="relative group">
                  <button className="px-2.5 py-1 text-xs rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 flex items-center gap-1.5 transition-colors">
                    <Zap className="w-3.5 h-3.5" />
                    <span>Load Template</span>
                  </button>
                  <div className="absolute right-0 top-full mt-1 w-56 rounded bg-[#0e1626] border border-slate-700 shadow-xl hidden group-hover:block z-20 py-1">
                    {Object.keys(templates).map((tk) => (
                      <button
                        key={tk}
                        onClick={() => handleApplyTemplate(tk)}
                        className="w-full text-left px-3 py-1.5 text-xs text-slate-300 hover:bg-cyan-950 hover:text-cyan-300 truncate"
                      >
                        {templates[tk].name || tk}
                      </button>
                    ))}
                  </div>
                </div>

                <button
                  onClick={() => setShowAddModal(true)}
                  className="px-2.5 py-1 text-xs rounded bg-cyan-700 hover:bg-cyan-600 text-white font-medium flex items-center gap-1 transition-colors"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>New Rule</span>
                </button>
              </div>
            </div>

            {/* Rules Table */}
            <div className="rounded border border-slate-800 bg-[#0c121e] overflow-hidden">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#0e1626] text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 px-3">State</th>
                    <th className="py-2 px-3">Rule Name</th>
                    <th className="py-2 px-3">Proto / Method</th>
                    <th className="py-2 px-3">Path Regex</th>
                    <th className="py-2 px-3">Status</th>
                    <th className="py-2 px-3">Hits</th>
                    <th className="py-2 px-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {rules.map((r) => (
                    <tr key={r.id} className="hover:bg-slate-800/30">
                      <td className="py-2 px-3">
                        <button
                          onClick={() => handleToggleRule(r)}
                          className={`w-3.5 h-3.5 rounded flex items-center justify-center border transition-colors ${
                            r.enabled
                              ? 'bg-emerald-600 border-emerald-500 text-white'
                              : 'bg-slate-800 border-slate-700 text-slate-500'
                          }`}
                        >
                          {r.enabled && <CheckCircle2 className="w-3 h-3" />}
                        </button>
                      </td>
                      <td className="py-2 px-3 font-semibold text-slate-200">{r.name}</td>
                      <td className="py-2 px-3 text-cyan-400">
                        {r.protocol.toUpperCase()} / {r.method}
                      </td>
                      <td className="py-2 px-3 text-amber-300 truncate max-w-[180px]">{r.path_pattern}</td>
                      <td className="py-2 px-3">
                        <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300">
                          HTTP {r.status_code}
                        </span>
                      </td>
                      <td className="py-2 px-3 text-emerald-400">{r.hit_count}</td>
                      <td className="py-2 px-3 text-right">
                        <button
                          onClick={() => handleDeleteRule(r.id)}
                          className="p-1 text-slate-400 hover:text-red-400 transition-colors"
                          title="Delete Rule"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* SUBTAB 4: INTERCEPTED ACTIVITY LOG */}
        {activeSubTab === 'activity' && (
          <div className="space-y-3">
            <div className="text-xs text-slate-400">
              Live chronological ledger of guest requests intercepted and answered by scripted rules.
            </div>

            {activity.length === 0 ? (
              <div className="p-8 text-center rounded border border-dashed border-slate-800 bg-[#0c121e]">
                <Activity className="w-8 h-8 text-slate-600 mx-auto mb-2" />
                <div className="text-xs font-semibold text-slate-300">No C2 Activity Recorded Yet</div>
                <div className="text-[11px] text-slate-400 mt-1">
                  When guest malware contacts simulated endpoints matching active rules, dispatch logs appear here in real time.
                </div>
              </div>
            ) : (
              <div className="rounded border border-slate-800 bg-[#0c121e] overflow-hidden">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#0e1626] text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 px-3">Time</th>
                      <th className="py-2 px-3">Client</th>
                      <th className="py-2 px-3">Request</th>
                      <th className="py-2 px-3">Matched Rule</th>
                      <th className="py-2 px-3">Status</th>
                      <th className="py-2 px-3">Payload Sent</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 font-mono">
                    {activity.map((act) => (
                      <tr key={act.id} className="hover:bg-slate-800/30">
                        <td className="py-2 px-3 text-slate-400 text-[11px]">{act.timestamp_iso.slice(11, 19)}</td>
                        <td className="py-2 px-3 text-slate-300">{act.client_ip}</td>
                        <td className="py-2 px-3 text-cyan-300">
                          {act.method} {act.path}
                        </td>
                        <td className="py-2 px-3 text-amber-400">{act.matched_rule_name}</td>
                        <td className="py-2 px-3 text-emerald-400">HTTP {act.status_code}</td>
                        <td className="py-2 px-3 text-slate-400">{act.bytes_sent} bytes</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* SUBTAB 5: GHOST C2 MIRAGE ENGINE */}
        {activeSubTab === 'ghost_c2' && (
          <div className="space-y-4 font-mono text-xs">
            {ghostToast && (
              <div className="p-2 rounded bg-cyan-950 border border-cyan-500/60 text-cyan-200 text-xs">
                {ghostToast}
              </div>
            )}

            {/* Mirage Engine Status Card */}
            <div className="p-3.5 rounded-lg bg-[#071322] border border-amber-500/40 shadow-lg flex flex-col gap-2.5">
              <div className="flex items-center justify-between border-b border-amber-500/20 pb-2">
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full bg-amber-400 animate-ping" />
                  <span className="text-amber-400 font-bold text-xs uppercase tracking-wider">
                    Ghost C2 Mirage Engine (Autonomous C2 Responder)
                  </span>
                </div>
                <span className="px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-700/50 text-[10px] font-bold">
                  AUTONOMOUS DISPATCH ACTIVE
                </span>
              </div>
              <p className="text-slate-400 text-[11px] leading-relaxed font-sans">
                Resurrects dead malware whose external C2 infrastructure is offline or returning NXDOMAIN.
                Dynamically overrides DNS resolution in QEMU guestfwd and synthetic MitM proxy to deliver HTTP 200/TLS responses and craft custom C2 taskings.
              </p>
              <div className="grid grid-cols-3 gap-2 text-[11px] pt-1">
                <div className="bg-[#040c17] p-2 rounded border border-[#143554]">
                  <span className="text-slate-400 text-[10px] block font-bold">SINKHOLED INDICATORS</span>
                  <span className="text-cyan-300 font-bold text-sm">{ghostC2?.sinkholed_count || 0}</span>
                </div>
                <div className="bg-[#040c17] p-2 rounded border border-[#143554]">
                  <span className="text-slate-400 text-[10px] block font-bold">ACTIVE C2 RULES</span>
                  <span className="text-amber-300 font-bold text-sm">{ghostC2?.rules_count || rules.length}</span>
                </div>
                <div className="bg-[#040c17] p-2 rounded border border-[#143554]">
                  <span className="text-slate-400 text-[10px] block font-bold">MIRAGE DAEMON</span>
                  <span className="text-emerald-400 font-bold text-sm">127.0.0.1:8080</span>
                </div>
              </div>
            </div>

            {/* Dynamic Sinkhole Management */}
            <div className="p-3.5 rounded-lg bg-[#0c121e] border border-slate-800 space-y-3">
              <div className="text-xs font-bold text-slate-200 flex items-center justify-between">
                <span>🔀 Active Sinkhole Overrides</span>
                <span className="text-[10px] text-slate-500 font-normal">Redirects outbound guest packets to synthetic daemon</span>
              </div>

              <div className="flex gap-2">
                <input
                  type="text"
                  value={sinkholeIndicator}
                  onChange={(e) => setSinkholeIndicator(e.target.value)}
                  placeholder="Enter C2 domain or IP (e.g. evil-c2-dead.org or 198.51.100.23)..."
                  className="flex-1 px-3 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-200 text-xs focus:outline-none focus:border-amber-500 font-mono"
                />
                <button
                  type="button"
                  id="btn-sinkhole-c2"
                  onClick={() => handleSinkholeAction()}
                  className="px-3 py-1.5 rounded bg-amber-600 hover:bg-amber-500 text-black font-bold text-xs cursor-pointer transition-colors flex items-center gap-1.5 shadow"
                >
                  <span>🔀</span>
                  <span>Sinkhole to Ghost C2</span>
                </button>
              </div>

              {ghostC2?.sinkholed_indicators && ghostC2.sinkholed_indicators.length > 0 ? (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {ghostC2.sinkholed_indicators.map((ind) => (
                    <span
                      key={ind}
                      className="px-2 py-1 rounded bg-[#071728] border border-amber-500/40 text-amber-200 text-[11px] flex items-center gap-2"
                    >
                      <span className="font-bold">{ind}</span>
                      <button
                        type="button"
                        onClick={() => handleSinkholeAction(ind, 'release')}
                        className="text-slate-400 hover:text-rose-400 text-[10px] cursor-pointer"
                        title="Release sinkhole"
                      >
                        ✕
                      </button>
                    </span>
                  ))}
                </div>
              ) : (
                <div className="text-slate-500 text-[11px] italic">
                  No manual overrides configured. Traffic falling back to default air-gapped simulation sinks.
                </div>
              )}
            </div>

            {/* Interactive Mock C2 Responder Form */}
            <div className="p-3.5 rounded-lg bg-[#0c121e] border border-slate-800 space-y-3">
              <div className="text-xs font-bold text-slate-200 flex items-center justify-between">
                <span>🚀 Interactive Mock C2 Responder (Mirage Injector)</span>
                <span className="text-[10px] text-slate-500 font-normal">Push custom server payload into active malware socket</span>
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="text-[10px] text-slate-400 block mb-1">Target Stream / Host</label>
                  <input
                    type="text"
                    value={mockStreamId}
                    onChange={(e) => setMockStreamId(e.target.value)}
                    placeholder="stream_id or default"
                    className="w-full px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-200 text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="text-[10px] text-slate-400 block mb-1">Status Code</label>
                  <select
                    value={mockStatusCode}
                    onChange={(e) => setMockStatusCode(Number(e.target.value))}
                    className="w-full px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-200 text-xs font-mono"
                  >
                    <option value={200}>200 OK</option>
                    <option value={201}>201 Created</option>
                    <option value={404}>404 Not Found</option>
                    <option value={500}>500 Internal Error</option>
                  </select>
                </div>
                <div>
                  <label className="text-[10px] text-slate-400 block mb-1">Content-Type</label>
                  <select
                    value={mockContentType}
                    onChange={(e) => setMockContentType(e.target.value)}
                    className="w-full px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-200 text-xs font-mono"
                  >
                    <option value="application/json">application/json</option>
                    <option value="text/plain">text/plain</option>
                    <option value="application/octet-stream">application/octet-stream</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Payload Body (Echoed to Malware)</label>
                <textarea
                  value={mockBody}
                  onChange={(e) => setMockBody(e.target.value)}
                  rows={4}
                  className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-emerald-400 text-xs font-mono focus:outline-none focus:border-amber-500"
                />
              </div>

              <div className="flex justify-end pt-1">
                <button
                  type="button"
                  id="btn-send-mock-c2"
                  onClick={handleSendMockResponse}
                  className="px-3 py-1.5 rounded bg-gradient-to-r from-amber-600 to-amber-500 hover:from-amber-500 hover:to-amber-400 text-black font-bold text-xs cursor-pointer transition-all shadow-[0_0_12px_rgba(245,158,11,0.4)] flex items-center gap-1.5"
                >
                  <span>🚀</span>
                  <span>Send to Guest Socket</span>
                </button>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Add Custom Rule Modal */}
      {showAddModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-lg rounded-lg border border-slate-700 bg-[#0c121e] p-5 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2">
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Plus className="w-4 h-4 text-cyan-400" />
                Create Scriptable C2 Responder Rule
              </h3>
              <button
                onClick={() => setShowAddModal(false)}
                className="text-slate-400 hover:text-slate-200 text-xs"
              >
                Cancel
              </button>
            </div>

            <form onSubmit={handleCreateRule} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Rule Name</label>
                <input
                  type="text"
                  value={formName}
                  onChange={(e) => setFormName(e.target.value)}
                  placeholder="e.g. Cobalt Strike Beacon Stager"
                  className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-200"
                  required
                />
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="block text-slate-400 mb-1">Protocol</label>
                  <select
                    value={formProto}
                    onChange={(e) => setFormProto(e.target.value)}
                    className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-200"
                  >
                    <option value="http">HTTP</option>
                    <option value="https">HTTPS</option>
                    <option value="all">ALL</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Method</label>
                  <select
                    value={formMethod}
                    onChange={(e) => setFormMethod(e.target.value)}
                    className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-200"
                  >
                    <option value="*">* (ANY)</option>
                    <option value="GET">GET</option>
                    <option value="POST">POST</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">HTTP Status</label>
                  <input
                    type="number"
                    value={formStatus}
                    onChange={(e) => setFormStatus(Number(e.target.value))}
                    className="w-full px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-200 font-mono"
                  />
                </div>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Path Pattern (Regex)</label>
                <input
                  type="text"
                  value={formPath}
                  onChange={(e) => setFormPath(e.target.value)}
                  placeholder="^/api/v1/beacon.*$"
                  className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-200 font-mono"
                  required
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Response Body Payload</label>
                <textarea
                  rows={4}
                  value={formBody}
                  onChange={(e) => setFormBody(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-200 font-mono text-[11px]"
                />
              </div>

              <div className="flex items-center justify-between pt-1">
                <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={formIsB64}
                    onChange={(e) => setFormIsB64(e.target.checked)}
                    style={{ accentColor: 'var(--ar-cyan, #00d2ff)' }}
                  />
                  <span>Payload is Base64 encoded binary shellcode</span>
                </label>
                <div className="flex items-center gap-1.5">
                  <span className="text-slate-400">Delay (ms):</span>
                  <input
                    type="number"
                    value={formDelay}
                    onChange={(e) => setFormDelay(Number(e.target.value))}
                    className="w-16 px-1.5 py-1 rounded bg-slate-900 border border-slate-700 text-slate-200 font-mono text-center"
                  />
                </div>
              </div>

              <div className="flex justify-end gap-2 pt-2 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowAddModal(false)}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-medium"
                >
                  Save & Activate Rule
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
