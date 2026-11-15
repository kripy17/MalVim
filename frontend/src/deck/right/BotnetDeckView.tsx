import React, { useState, useEffect, useCallback } from 'react';
import {
  ShieldAlert,
  Terminal,
  Activity,
  RefreshCw,
  Cpu,
  Radio,
  Lock,
  Unlock,
  Download,
  AlertTriangle,
  Zap,
  Globe,
  Copy,
  Check,
  Server,
  Layers,
} from 'lucide-react';
import {
  BotnetTelemetryReport,
  BotnetTelnetAttempt,
  BotnetAttackTask,
} from '../../types/telemetry';

interface BotnetDeckViewProps {
  sessionId?: string;
  osProfile?: string;
}

export const BotnetDeckView: React.FC<BotnetDeckViewProps> = ({
  sessionId,
  osProfile,
}) => {
  const [report, setReport] = useState<BotnetTelemetryReport | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedText, setCopiedText] = useState<string | null>(null);
  const [activeSubTab, setActiveSubTab] = useState<'telnet' | 'mirai' | 'stage2'>('telnet');

  const fetchBotnetTelemetry = useCallback(async () => {
    if (!sessionId || sessionId === 'standby') {
      setReport(null);
      return;
    }

    setIsLoading(true);
    setError(null);
    try {
      const resp = await fetch(`/api/v1/sessions/${sessionId}/botnet/telemetry`);
      if (resp.ok) {
        const data: BotnetTelemetryReport = await resp.json();
        setReport(data);
      } else {
        setReport(null);
      }
    } catch (err: any) {
      setError(err.message || 'Failed to fetch botnet telemetry');
    } finally {
      setIsLoading(false);
    }
  }, [sessionId]);

  useEffect(() => {
    fetchBotnetTelemetry();
    const interval = setInterval(fetchBotnetTelemetry, 5000);
    return () => clearInterval(interval);
  }, [fetchBotnetTelemetry]);

  const copyToClipboard = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedText(id);
    setTimeout(() => setCopiedText(null), 2000);
  };

  const isMultiArchProfile =
    osProfile?.includes('mips') ||
    osProfile?.includes('arm') ||
    osProfile === 'linux_x86';

  const telnetAttempts: BotnetTelnetAttempt[] = report?.telnet_attempts || [];
  const miraiAttacks: BotnetAttackTask[] = report?.mirai_attacks || [];
  const stage2Urls: string[] = report?.stage2_downloads || [];
  const ircCommands = report?.irc_commands || [];
  const dhtPings = report?.dht_pings || [];

  const successfulLogins = telnetAttempts.filter((t) => t.login_success).length;

  return (
    <div className="flex flex-col h-full bg-[#080C14] text-slate-200 overflow-hidden font-sans">
      {/* Top Banner / Stats Header */}
      <div className="p-3 border-b border-slate-800/80 bg-slate-950/60 shrink-0">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="p-1.5 rounded-lg bg-purple-500/15 text-purple-400 border border-purple-500/30">
              <Cpu className="h-4 w-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-xs font-bold font-mono text-slate-100 uppercase tracking-tight">
                  IoT Hardware &amp; Botnet Simulation Harness
                </span>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30">
                  {isMultiArchProfile ? `Target: ${osProfile}` : 'Air-Gapped Sinks'}
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Mirai C2 binary responder, Telnet honeypot, Gafgyt IRC, and Mozi P2P DHT datagram sink
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={fetchBotnetTelemetry}
              disabled={isLoading}
              className="flex items-center gap-1 px-2.5 py-1 text-xs font-mono rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-300 transition-colors"
              title="Refresh telemetry"
            >
              <RefreshCw className={`h-3 w-3 ${isLoading ? 'animate-spin text-cyan-400' : ''}`} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {/* Metrics Grid */}
        <div className="grid grid-cols-4 gap-2 mt-3 font-mono text-xs">
          <div className="p-2 rounded-lg bg-slate-900/60 border border-slate-800 flex items-center justify-between">
            <span className="text-slate-400 text-[11px]">Telnet Logins</span>
            <div className="flex items-center gap-1.5">
              <span className="font-bold text-emerald-400">{successfulLogins}</span>
              <span className="text-slate-500 text-[10px]">/ {telnetAttempts.length} att</span>
            </div>
          </div>

          <div className="p-2 rounded-lg bg-slate-900/60 border border-slate-800 flex items-center justify-between">
            <span className="text-slate-400 text-[11px]">Mirai Attacks</span>
            <span className={`font-bold ${miraiAttacks.length > 0 ? 'text-red-400' : 'text-slate-400'}`}>
              {miraiAttacks.length}
            </span>
          </div>

          <div className="p-2 rounded-lg bg-slate-900/60 border border-slate-800 flex items-center justify-between">
            <span className="text-slate-400 text-[11px]">Stage-2 Payloads</span>
            <span className={`font-bold ${stage2Urls.length > 0 ? 'text-amber-400' : 'text-slate-400'}`}>
              {stage2Urls.length}
            </span>
          </div>

          <div className="p-2 rounded-lg bg-slate-900/60 border border-slate-800 flex items-center justify-between">
            <span className="text-slate-400 text-[11px]">IRC &amp; P2P DHT</span>
            <span className="font-bold text-cyan-400">
              {ircCommands.length + dhtPings.length}
            </span>
          </div>
        </div>
      </div>

      {/* Sub-tabs Navigation */}
      <div className="flex border-b border-slate-800/80 bg-slate-950/40 px-3 shrink-0 font-mono text-xs">
        <button
          onClick={() => setActiveSubTab('telnet')}
          className={`px-3 py-2 border-b-2 font-medium transition-colors flex items-center gap-1.5 ${
            activeSubTab === 'telnet'
              ? 'border-cyan-400 text-cyan-300 bg-cyan-950/20'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Lock className="h-3 w-3" />
          <span>Telnet Honeypot</span>
          <span className="text-[10px] px-1 rounded bg-slate-800 text-slate-300">
            {telnetAttempts.length}
          </span>
        </button>

        <button
          onClick={() => setActiveSubTab('mirai')}
          className={`px-3 py-2 border-b-2 font-medium transition-colors flex items-center gap-1.5 ${
            activeSubTab === 'mirai'
              ? 'border-purple-400 text-purple-300 bg-purple-950/20'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Zap className="h-3 w-3" />
          <span>Mirai C2 Commands</span>
          <span className="text-[10px] px-1 rounded bg-slate-800 text-slate-300">
            {miraiAttacks.length}
          </span>
        </button>

        <button
          onClick={() => setActiveSubTab('stage2')}
          className={`px-3 py-2 border-b-2 font-medium transition-colors flex items-center gap-1.5 ${
            activeSubTab === 'stage2'
              ? 'border-amber-400 text-amber-300 bg-amber-950/20'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Download className="h-3 w-3" />
          <span>Stage-2 Binaries &amp; P2P</span>
          <span className="text-[10px] px-1 rounded bg-slate-800 text-slate-300">
            {stage2Urls.length + ircCommands.length + dhtPings.length}
          </span>
        </button>
      </div>

      {/* Main Content View */}
      <div className="flex-1 overflow-y-auto p-3 space-y-3">
        {/* SubTab 1: Telnet Brute Force Trap */}
        {activeSubTab === 'telnet' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs text-slate-400 font-mono">
              <span>TRAPPED TELNET PROBES &amp; BRUTE-FORCE LOGINS (PORTS 23 / 2323)</span>
              <span>Dictionary: Top 25 Mirai/Gafgyt Credentials</span>
            </div>

            {telnetAttempts.length === 0 ? (
              <div className="p-8 rounded-xl bg-slate-950/40 border border-slate-800/80 text-center">
                <ShieldAlert className="h-8 w-8 text-slate-600 mx-auto mb-2" />
                <div className="text-xs font-mono text-slate-300 font-semibold">
                  No Telnet Probes Captured Yet
                </div>
                <p className="text-[11px] text-slate-500 font-sans mt-1 max-w-md mx-auto">
                  When an IoT worm or Mirai scanner attempts credential brute-forcing against ports 23 or 2323, the rootless honeypot captures the username, password, and staged shell payloads.
                </p>
              </div>
            ) : (
              <div className="border border-slate-800 rounded-xl overflow-hidden bg-slate-950/60">
                <table className="w-full text-left text-xs font-mono border-collapse">
                  <thead>
                    <tr className="bg-slate-900/80 border-b border-slate-800 text-slate-400 text-[11px]">
                      <th className="py-2 px-3">TIMESTAMP</th>
                      <th className="py-2 px-3">CLIENT IP:PORT</th>
                      <th className="py-2 px-3">CREDENTIALS</th>
                      <th className="py-2 px-3">RESULT</th>
                      <th className="py-2 px-3">COMMANDS EXECUTED</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 text-[11px]">
                    {telnetAttempts.map((att, idx) => (
                      <tr key={idx} className="hover:bg-slate-900/40 transition-colors">
                        <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                          {att.timestamp ? new Date(att.timestamp).toLocaleTimeString() : 'N/A'}
                        </td>
                        <td className="py-2 px-3 text-cyan-400 font-medium whitespace-nowrap">
                          {att.client_ip}:{att.client_port}
                        </td>
                        <td className="py-2 px-3">
                          <span className="text-slate-200 font-bold">{att.username}</span>
                          <span className="text-slate-500"> : </span>
                          <span className="text-amber-400">{att.password_masked}</span>
                        </td>
                        <td className="py-2 px-3 whitespace-nowrap">
                          {att.login_success ? (
                            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 text-[10px] font-bold">
                              <Unlock className="h-2.5 w-2.5" />
                              SUCCESS
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-red-500/15 text-red-400 border border-red-500/30 text-[10px]">
                              <Lock className="h-2.5 w-2.5" />
                              REJECTED
                            </span>
                          )}
                        </td>
                        <td className="py-2 px-3">
                          {att.commands && att.commands.length > 0 ? (
                            <div className="space-y-1">
                              {att.commands.map((cmd, cIdx) => (
                                <div
                                  key={cIdx}
                                  className="flex items-center justify-between gap-2 p-1 rounded bg-black/60 border border-slate-800 text-slate-300 font-mono text-[10px]"
                                >
                                  <span className="truncate max-w-sm">{cmd}</span>
                                  <button
                                    onClick={() => copyToClipboard(cmd, `cmd-${idx}-${cIdx}`)}
                                    className="text-slate-500 hover:text-slate-200 shrink-0"
                                    title="Copy command"
                                  >
                                    {copiedText === `cmd-${idx}-${cIdx}` ? (
                                      <Check className="h-3 w-3 text-emerald-400" />
                                    ) : (
                                      <Copy className="h-3 w-3" />
                                    )}
                                  </button>
                                </div>
                              ))}
                            </div>
                          ) : (
                            <span className="text-slate-500 italic">No post-auth commands</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* SubTab 2: Mirai C2 Binary Command Stream */}
        {activeSubTab === 'mirai' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs text-slate-400 font-mono">
              <span>DECODED MIRAI CNC ATTACK PROTOCOL (PORT 48101 / MIRAI HANDSHAKE)</span>
              <span>Decoded Binary Flood Tasks</span>
            </div>

            {miraiAttacks.length === 0 ? (
              <div className="p-8 rounded-xl bg-slate-950/40 border border-slate-800/80 text-center">
                <Zap className="h-8 w-8 text-slate-600 mx-auto mb-2" />
                <div className="text-xs font-mono text-slate-300 font-semibold">
                  No Mirai Attack Packets Decoded
                </div>
                <p className="text-[11px] text-slate-500 font-sans mt-1 max-w-md mx-auto">
                  The Mirai CNC binary responder actively acknowledges initial check-ins (`\x00\x00\x00\x01`) and records all subsequent DDoS commands (UDP, SYN, ACK, GRE, HTTP floods).
                </p>
              </div>
            ) : (
              <div className="border border-slate-800 rounded-xl overflow-hidden bg-slate-950/60">
                <table className="w-full text-left text-xs font-mono border-collapse">
                  <thead>
                    <tr className="bg-slate-900/80 border-b border-slate-800 text-slate-400 text-[11px]">
                      <th className="py-2 px-3">TIMESTAMP</th>
                      <th className="py-2 px-3">ATTACK TYPE</th>
                      <th className="py-2 px-3">TARGET IP:PORT</th>
                      <th className="py-2 px-3">DURATION</th>
                      <th className="py-2 px-3">EXTRA FLAGS</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 text-[11px]">
                    {miraiAttacks.map((atk, idx) => (
                      <tr key={idx} className="hover:bg-slate-900/40 transition-colors">
                        <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                          {atk.timestamp ? new Date(atk.timestamp).toLocaleTimeString() : 'N/A'}
                        </td>
                        <td className="py-2 px-3 whitespace-nowrap">
                          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-red-500/15 text-red-400 border border-red-500/30 text-[10px] font-bold">
                            <Zap className="h-2.5 w-2.5" />
                            {atk.attack_type.toUpperCase()}
                          </span>
                        </td>
                        <td className="py-2 px-3 text-cyan-300 font-bold whitespace-nowrap">
                          {atk.target_ip}:{atk.target_port}
                        </td>
                        <td className="py-2 px-3 text-amber-300 whitespace-nowrap">
                          {atk.duration_sec}s
                        </td>
                        <td className="py-2 px-3 text-slate-400 text-[10px]">
                          <code>{JSON.stringify(atk.extra_flags)}</code>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* SubTab 3: Stage-2 Binaries & P2P */}
        {activeSubTab === 'stage2' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs text-slate-400 font-mono">
              <span>CARVED STAGE-2 DOWNLOAD URLs &amp; P2P BOTNET TRAFFIC</span>
              <span>Wget / TFTP / IRC / Mozi DHT</span>
            </div>

            {/* Stage-2 Download URLs */}
            <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800">
              <div className="text-xs font-mono font-bold text-slate-200 mb-2 flex items-center gap-2">
                <Download className="h-3.5 w-3.5 text-amber-400" />
                <span>Carved Downloader Commands ({stage2Urls.length})</span>
              </div>
              {stage2Urls.length === 0 ? (
                <div className="text-[11px] text-slate-500 italic py-2">
                  No stage-2 binary download URLs carved from post-exploitation commands yet.
                </div>
              ) : (
                <div className="space-y-1.5">
                  {stage2Urls.map((url, idx) => (
                    <div
                      key={idx}
                      className="flex items-center justify-between gap-2 p-2 rounded-lg bg-black/60 border border-slate-800 text-xs font-mono"
                    >
                      <span className="text-amber-300 truncate">{url}</span>
                      <button
                        onClick={() => copyToClipboard(url, `url-${idx}`)}
                        className="text-slate-400 hover:text-slate-100 flex items-center gap-1 text-[10px] uppercase font-bold shrink-0"
                      >
                        {copiedText === `url-${idx}` ? (
                          <Check className="h-3 w-3 text-emerald-400" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        <span>Copy</span>
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* IRC & DHT Activity */}
            <div className="grid grid-cols-2 gap-3">
              <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800">
                <div className="text-xs font-mono font-bold text-slate-200 mb-2 flex items-center gap-2">
                  <Radio className="h-3.5 w-3.5 text-cyan-400" />
                  <span>Gafgyt / IRC Commands ({ircCommands.length})</span>
                </div>
                {ircCommands.length === 0 ? (
                  <div className="text-[11px] text-slate-500 italic py-2">
                    No IRC commands captured on port 6667
                  </div>
                ) : (
                  <div className="space-y-1">
                    {ircCommands.map((irc, idx) => (
                      <div key={idx} className="p-1.5 rounded bg-black/50 text-[10px] font-mono text-slate-300">
                        <span className="text-cyan-400">{irc.channel}:</span> {irc.command}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="p-3 rounded-xl bg-slate-950/60 border border-slate-800">
                <div className="text-xs font-mono font-bold text-slate-200 mb-2 flex items-center gap-2">
                  <Layers className="h-3.5 w-3.5 text-purple-400" />
                  <span>Mozi P2P DHT Pings ({dhtPings.length})</span>
                </div>
                {dhtPings.length === 0 ? (
                  <div className="text-[11px] text-slate-500 italic py-2">
                    No Mozi P2P DHT datagrams captured
                  </div>
                ) : (
                  <div className="space-y-1">
                    {dhtPings.map((dht, idx) => (
                      <div key={idx} className="p-1.5 rounded bg-black/50 text-[10px] font-mono text-slate-300">
                        Peer: <code className="text-purple-300">{dht.peer_id}</code>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
