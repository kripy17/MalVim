import React, { useState } from 'react';
import { Search, Copy, Check, ShieldAlert, Cpu, HardDrive, Terminal } from 'lucide-react';

export interface SubmissionItem {
  id: string;
  sampleName: string;
  sampleType: string;
  size: string;
  arch: string;
  osProfile: string;
  verdict: 'malicious' | 'suspicious' | 'clean';
  score: number;
  mitreTags: string[];
  sha256: string;
  duration: string;
  timestamp: string;
}

const MOCK_SUBMISSIONS: SubmissionItem[] = [
  {
    id: 'det-01',
    sampleName: 'miner_sim.sh',
    sampleType: 'ELF Shell Script',
    size: '42.1 KB',
    arch: 'x86_64',
    osProfile: '🐧 Ubuntu 24.04',
    verdict: 'malicious',
    score: 98,
    mitreTags: ['T1059.004', 'T1496', 'T1071.001'],
    sha256: 'a1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890',
    duration: '01:42',
    timestamp: '2 mins ago',
  },
  {
    id: 'det-02',
    sampleName: 'payload_ironchain.exe',
    sampleType: 'PE32+ Executable',
    size: '1.4 MB',
    arch: 'x86_64',
    osProfile: '🪟 Win10 x64',
    verdict: 'malicious',
    score: 100,
    mitreTags: ['T1486', 'T1027', 'T1082'],
    sha256: '9f811f42e20b387461a293817f0a8231908ab1c324567890abcdef1234567890',
    duration: '02:00',
    timestamp: '14 mins ago',
  },
  {
    id: 'det-03',
    sampleName: 'invoice_scanner.ps1',
    sampleType: 'PowerShell Script',
    size: '18.2 KB',
    arch: 'Script',
    osProfile: '🪟 Win11 23H2',
    verdict: 'suspicious',
    score: 64,
    mitreTags: ['T1059.001', 'T1056'],
    sha256: '5c8d20e1a49fb21938a1928374a56b7c8d9e0f1a234567890abcdef1234567890',
    duration: '01:15',
    timestamp: '42 mins ago',
  },
  {
    id: 'det-04',
    sampleName: 'quarterly_financial_report.pdf',
    sampleType: 'PDF Document',
    size: '840 KB',
    arch: 'Document',
    osProfile: '🪟 Win10 x64',
    verdict: 'clean',
    score: 0,
    mitreTags: [],
    sha256: '729b3910c284918237461524356a7b8c9d0e1f2a34567890abcdef1234567890',
    duration: '02:00',
    timestamp: '1 hour ago',
  },
];

export interface SubmissionsTableProps {
  onSelectTask?: (id: string) => void;
}

export const SubmissionsTable: React.FC<SubmissionsTableProps> = ({ onSelectTask }) => {
  const [search, setSearch] = useState('');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = (e: React.MouseEvent, text: string, id: string) => {
    e.stopPropagation();
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1500);
  };

  return (
    <div className="flex-1 flex flex-col overflow-hidden bg-[#06090F] select-none">
      {/* 1. Summary Stats Strip */}
      <div className="h-[46px] bg-[#0B0F17] border-b border-slate-800/80 px-5 flex items-center justify-between flex-shrink-0">
        <div className="flex items-center gap-5">
          <div className="flex flex-col">
            <span className="text-[10px] uppercase tracking-wider text-slate-500 font-semibold">Total Detonations</span>
            <span className="font-mono text-sm font-bold text-white">42</span>
          </div>

          <div className="w-px h-6 bg-slate-800" />

          <div className="flex flex-col">
            <span className="text-[10px] uppercase tracking-wider text-red-400 font-semibold">🔴 Malicious</span>
            <span className="font-mono text-sm font-bold text-red-400">28</span>
          </div>

          <div className="flex flex-col">
            <span className="text-[10px] uppercase tracking-wider text-amber-400 font-semibold">🟡 Suspicious</span>
            <span className="font-mono text-sm font-bold text-amber-400">10</span>
          </div>

          <div className="flex flex-col">
            <span className="text-[10px] uppercase tracking-wider text-emerald-400 font-semibold">🟢 Clean</span>
            <span className="font-mono text-sm font-bold text-emerald-400">4</span>
          </div>
        </div>

        <div className="flex items-center gap-4 text-xs font-mono text-slate-400">
          <span className="px-2 py-0.5 rounded bg-[#04060A] border border-slate-800 flex items-center gap-1.5">
            <Cpu className="w-3.5 h-3.5 text-cyan-400" />
            KVM Engine: Active (QEMU 8.2)
          </span>
          <span className="px-2 py-0.5 rounded bg-[#04060A] border border-slate-800 flex items-center gap-1.5">
            <HardDrive className="w-3.5 h-3.5 text-indigo-400" />
            RAM: 3.8 / 8.0 GB
          </span>
          <span className="px-2 py-0.5 rounded bg-[#04060A] border border-slate-800 flex items-center gap-1.5">
            <ShieldAlert className="w-3.5 h-3.5 text-emerald-400" />
            Suricata IDS: Active
          </span>
        </div>
      </div>

      {/* 2. Filter Rail / Query Bar */}
      <div className="h-11 bg-[#06090F] border-b border-slate-800/80 px-5 flex items-center justify-between gap-3 flex-shrink-0">
        <div className="flex items-center gap-3 flex-1">
          <div className="relative w-80">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search Hashes, Sample Names, IPs..."
              className="w-full bg-[#0B0F17] border border-slate-800/80 rounded px-3 py-1.5 pl-8 text-xs font-mono text-white placeholder-slate-500 outline-none focus:border-cyan-500 focus:shadow-[0_0_8px_rgba(6,182,212,0.25)] transition-all"
            />
          </div>

          <select className="bg-[#0B0F17] border border-slate-800/80 rounded px-2.5 py-1.5 text-xs text-slate-300 outline-none cursor-pointer">
            <option>All Environments (Ubuntu, Win10, Win11)</option>
            <option>🐧 Ubuntu 24.04 LTS</option>
            <option>🪟 Windows 10 x64</option>
            <option>🪟 Windows 11 23H2</option>
          </select>

          <select className="bg-[#0B0F17] border border-slate-800/80 rounded px-2.5 py-1.5 text-xs text-slate-300 outline-none cursor-pointer">
            <option>All Threat Verdicts</option>
            <option>🔴 Malicious Only</option>
            <option>🟡 Suspicious Only</option>
            <option>🟢 Clean Only</option>
          </select>

          <div className="flex items-center gap-1.5 ml-2">
            <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/40 text-cyan-400 cursor-pointer">All Tags</span>
            <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-[#0B0F17] border border-slate-800 text-slate-400 hover:text-white cursor-pointer">Ransomware</span>
            <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-[#0B0F17] border border-slate-800 text-slate-400 hover:text-white cursor-pointer">Cryptominer</span>
            <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-[#0B0F17] border border-slate-800 text-slate-400 hover:text-white cursor-pointer">Stealer</span>
          </div>
        </div>
      </div>

      {/* 3. Dense Table Body */}
      <div className="flex-1 overflow-y-auto px-5 py-3">
        <table className="w-full border-separate border-spacing-y-1 text-xs">
          <thead>
            <tr className="text-left text-[10px] uppercase font-semibold text-slate-500 tracking-wider">
              <th className="py-2 px-3 w-16">PREVIEW</th>
              <th className="py-2 px-3 w-56">SAMPLE NAME</th>
              <th className="py-2 px-3 w-36">ENVIRONMENT</th>
              <th className="py-2 px-3 w-40">THREAT VERDICT</th>
              <th className="py-2 px-3">MITRE ATT&CK TECHNIQUES</th>
              <th className="py-2 px-3 w-44">SHA-256</th>
              <th className="py-2 px-3 w-20">DURATION</th>
              <th className="py-2 px-3 w-24 text-right">ACTION</th>
            </tr>
          </thead>
          <tbody>
            {MOCK_SUBMISSIONS.map((item) => (
              <tr
                key={item.id}
                onClick={() => onSelectTask?.(item.id)}
                className="bg-[#0B0F17] hover:bg-[#0F172A] border border-slate-800/80 hover:border-cyan-500/40 transition-all cursor-pointer group"
              >
                <td className="py-2.5 px-3 border-y border-l border-slate-800/80 rounded-l">
                  <div className="w-14 h-9 bg-[#04060A] border border-slate-800 rounded flex items-center justify-center">
                    <Terminal className="w-4 h-4 text-cyan-400 opacity-80" />
                  </div>
                </td>

                <td className="py-2.5 px-3 border-y border-slate-800/80">
                  <div className="flex flex-col">
                    <span className="font-semibold text-white group-hover:text-cyan-300 transition-colors">{item.sampleName}</span>
                    <span className="text-[11px] text-slate-500 font-mono">{item.sampleType} · {item.size} · {item.arch}</span>
                  </div>
                </td>

                <td className="py-2.5 px-3 border-y border-slate-800/80 font-mono text-[11px] text-slate-300">
                  <span className="px-1.5 py-0.5 rounded bg-[#0F172A] border border-slate-800">
                    {item.osProfile}
                  </span>
                </td>

                <td className="py-2.5 px-3 border-y border-slate-800/80">
                  <div className="flex flex-col gap-1">
                    <span
                      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-bold w-fit ${
                        item.verdict === 'malicious'
                          ? 'bg-red-500/15 text-red-400 border border-red-500/40'
                          : item.verdict === 'suspicious'
                          ? 'bg-amber-500/15 text-amber-400 border border-amber-500/40'
                          : 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/40'
                      }`}
                    >
                      {item.verdict === 'malicious' ? '🔴 MALICIOUS' : item.verdict === 'suspicious' ? '🟡 SUSPICIOUS' : '🟢 CLEAN'}{' '}
                      {item.score}/100
                    </span>
                    <div className="w-20 h-1 bg-slate-800 rounded-full overflow-hidden">
                      <div
                        className={`h-full ${
                          item.verdict === 'malicious'
                            ? 'bg-red-500'
                            : item.verdict === 'suspicious'
                            ? 'bg-amber-500'
                            : 'bg-emerald-500'
                        }`}
                        style={{ width: `${Math.max(4, item.score)}%` }}
                      />
                    </div>
                  </div>
                </td>

                <td className="py-2.5 px-3 border-y border-slate-800/80">
                  <div className="flex flex-wrap gap-1">
                    {item.mitreTags.length > 0 ? (
                      item.mitreTags.map((tag) => (
                        <span key={tag} className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/35">
                          {tag}
                        </span>
                      ))
                    ) : (
                      <span className="text-[11px] text-slate-500 italic">None triggered</span>
                    )}
                  </div>
                </td>

                <td className="py-2.5 px-3 border-y border-slate-800/80 font-mono text-[11px]">
                  <button
                    onClick={(e) => handleCopy(e, item.sha256, item.id)}
                    className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-sky-500/10 border border-sky-500/30 text-sky-300 hover:bg-sky-500/20 hover:text-white transition-all cursor-pointer"
                    title="Click to copy full SHA-256"
                  >
                    <span>{item.sha256.slice(0, 12)}...</span>
                    {copiedId === item.id ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3 text-sky-400" />}
                  </button>
                </td>

                <td className="py-2.5 px-3 border-y border-slate-800/80 font-mono text-[11px] text-slate-300">
                  {item.duration}
                </td>

                <td className="py-2.5 px-3 border-y border-r border-slate-800/80 rounded-r text-right">
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectTask?.(item.id);
                    }}
                    className="px-2.5 py-1 rounded bg-[#0F172A] hover:bg-cyan-500/20 text-slate-300 hover:text-cyan-300 border border-slate-800 hover:border-cyan-500/40 transition-all font-mono text-[11px] cursor-pointer"
                  >
                    Inspect
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
