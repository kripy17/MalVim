import React from 'react';
import { ShieldAlert, Download, Printer, FileText, CheckCircle2 } from 'lucide-react';

export interface AnalysisReportProps {
  taskId?: string;
  sampleName?: string;
  sha256?: string;
  score?: number;
}

export const AnalysisReport: React.FC<AnalysisReportProps> = ({
  taskId = 'DET-8492',
  sampleName = 'miner_sim.sh',
  sha256 = 'a1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890',
  score = 98,
}) => {
  return (
    <div className="flex-1 overflow-y-auto p-6 bg-[#04060A] flex justify-center select-none">
      <div className="w-full max-w-[1100px] bg-[#0B0F17] border border-slate-800 rounded-lg p-8 flex flex-col gap-6 shadow-2xl">
        {/* Banner */}
        <div className="flex items-start justify-between border-b border-slate-800 pb-5">
          <div>
            <div className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 text-[10px] font-mono font-bold uppercase mb-2">
              FORENSIC TIER-1 INCIDENT REPORT
            </div>
            <h1 className="text-xl font-bold text-white">Malware Detonation Incident #{taskId}</h1>
            <p className="font-mono text-xs text-slate-400 mt-1">
              Target: <span className="text-white font-semibold">{sampleName}</span> | SHA-256: <span className="text-cyan-400">{sha256}</span>
            </p>
          </div>

          <div className="bg-red-500/10 border-2 border-red-500 rounded-lg px-6 py-3 text-center shadow-[0_0_20px_rgba(239,68,68,0.2)]">
            <div className="font-mono text-4xl font-extrabold text-red-400">{score}</div>
            <div className="text-[10px] font-bold text-red-300 uppercase tracking-wider">MALICIOUS SCORE</div>
          </div>
        </div>

        {/* Executive Summary */}
        <div className="bg-[#0F172A] border border-slate-800 rounded p-4 text-xs leading-relaxed text-slate-300">
          <h3 className="text-xs font-bold uppercase tracking-wider text-cyan-400 mb-2">Executive Incident Summary</h3>
          <p>
            Automated KVM sandbox execution of <strong className="text-white">{sampleName}</strong> revealed high-severity malicious behavior characterized by unauthorized cryptomining payload deployment, persistent outbound Stratum mining communication, and active attempts to access host credentials via honeytoken canary paths (<code className="text-purple-300">~/.aws/credentials</code>). The sample triggered Suricata IDS Rule SID 2024891 and attempted network beaconing to known mining pools.
          </p>
        </div>

        {/* MITRE ATT&CK Matrix Heatmap */}
        <div>
          <h3 className="text-xs font-bold uppercase tracking-wider text-cyan-400 mb-3">MITRE ATT&CK Behavioral Mapping</h3>
          <div className="grid grid-cols-4 gap-3 text-xs">
            <div className="bg-[#0F172A] border border-slate-800 rounded p-3 flex flex-col gap-2">
              <span className="font-bold text-cyan-300 border-b border-slate-800 pb-1">Execution (TA0002)</span>
              <span className="font-mono text-[11px] px-2 py-1 rounded bg-[#04060A] text-red-300 border border-red-500/30">T1059.004 Unix Shell</span>
              <span className="font-mono text-[11px] px-2 py-1 rounded bg-[#04060A] text-red-300 border border-red-500/30">T1204 User Execution</span>
            </div>

            <div className="bg-[#0F172A] border border-slate-800 rounded p-3 flex flex-col gap-2">
              <span className="font-bold text-cyan-300 border-b border-slate-800 pb-1">Impact (TA0040)</span>
              <span className="font-mono text-[11px] px-2 py-1 rounded bg-[#04060A] text-red-300 border border-red-500/30">T1496 Resource Hijacking</span>
            </div>

            <div className="bg-[#0F172A] border border-slate-800 rounded p-3 flex flex-col gap-2">
              <span className="font-bold text-cyan-300 border-b border-slate-800 pb-1">Credential Access (TA0006)</span>
              <span className="font-mono text-[11px] px-2 py-1 rounded bg-[#04060A] text-purple-300 border border-purple-500/30">T1552.001 Credentials in Files</span>
            </div>

            <div className="bg-[#0F172A] border border-slate-800 rounded p-3 flex flex-col gap-2">
              <span className="font-bold text-cyan-300 border-b border-slate-800 pb-1">Command & Control (TA0011)</span>
              <span className="font-mono text-[11px] px-2 py-1 rounded bg-[#04060A] text-red-300 border border-red-500/30">T1071.001 Web Protocols</span>
            </div>
          </div>
        </div>

        {/* Network IOCs */}
        <div>
          <h3 className="text-xs font-bold uppercase tracking-wider text-cyan-400 mb-3">Extracted Indicators of Compromise (IOCs)</h3>
          <div className="bg-[#0F172A] border border-slate-800 rounded overflow-hidden">
            <table className="w-full text-xs font-mono text-left">
              <thead className="bg-[#04060A] text-slate-500 text-[10px] uppercase">
                <tr>
                  <th className="p-2.5">TYPE</th>
                  <th className="p-2.5">VALUE</th>
                  <th className="p-2.5">CONTEXT</th>
                  <th className="p-2.5">SEVERITY</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800 text-slate-300">
                <tr>
                  <td className="p-2.5 text-cyan-400">DOMAIN</td>
                  <td className="p-2.5">pool.supportxmr.com</td>
                  <td className="p-2.5">Cryptonight Mining Pool Endpoint</td>
                  <td className="p-2.5 text-red-400 font-bold">MALICIOUS</td>
                </tr>
                <tr>
                  <td className="p-2.5 text-cyan-400">IP ADDRESS</td>
                  <td className="p-2.5">198.51.100.42:3333</td>
                  <td className="p-2.5">Stratum Outbound Connection</td>
                  <td className="p-2.5 text-red-400 font-bold">MALICIOUS</td>
                </tr>
                <tr>
                  <td className="p-2.5 text-cyan-400">HONEYTOKEN</td>
                  <td className="p-2.5">~/.aws/credentials</td>
                  <td className="p-2.5">Accessed by PID 4128</td>
                  <td className="p-2.5 text-purple-400 font-bold">CRITICAL</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        {/* Actions */}
        <div className="flex justify-end gap-3 pt-3 border-t border-slate-800">
          <button className="px-3.5 py-1.5 rounded bg-[#0F172A] hover:bg-slate-800 border border-slate-800 text-slate-300 text-xs flex items-center gap-2 cursor-pointer">
            <Printer className="w-3.5 h-3.5" />
            Print Report
          </button>
          <button className="px-3.5 py-1.5 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-300 text-xs flex items-center gap-2 cursor-pointer">
            <Download className="w-3.5 h-3.5" />
            Export JSON IOCs
          </button>
        </div>
      </div>
    </div>
  );
};
