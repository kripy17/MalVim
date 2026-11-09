import React, { useState } from 'react';
import { Upload, X, Shield, Cpu, Network, Key, Play } from 'lucide-react';

export interface NewTaskModalProps {
  isOpen: boolean;
  onClose: () => void;
  onDetonate: (config: any) => void;
  mode?: 'file' | 'url' | 'safebrowsing';
}

export const NewTaskModal: React.FC<NewTaskModalProps> = ({
  isOpen,
  onClose,
  onDetonate,
  mode = 'file',
}) => {
  const [taskType, setTaskType] = useState<'file' | 'url' | 'safebrowsing'>(mode);
  const [selectedOs, setSelectedOs] = useState<'ubuntu' | 'win10' | 'win11' | 'alpine'>('ubuntu');
  const [timeoutSec, setTimeoutSec] = useState(180);
  const [cmdArgs, setCmdArgs] = useState('--stealth --network-timeout 30');
  const [targetUrl, setTargetUrl] = useState(
    mode === 'url' ? 'http://103.224.182.251/gate.php' : ''
  );
  const [routing, setRouting] = useState<'mitm' | 'fakedns' | 'airgap'>('mitm');
  const [honeytokens, setHoneytokens] = useState(true);

  if (!isOpen) return null;

  return (
    <div
      onClick={onClose}
      className="fixed inset-0 bg-black/85 backdrop-blur-sm flex items-center justify-center p-4 z-50 select-none"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-[1040px] max-h-[90vh] bg-[#0B0F17] border border-slate-700/80 rounded-lg flex flex-col overflow-hidden shadow-[0_25px_60px_rgba(0,0,0,0.9),0_0_1px_#06B6D4]"
      >
        {/* Header */}
        <div className="h-12 bg-[#0F172A] border-b border-slate-800 px-5 flex items-center justify-between flex-shrink-0">
          <div className="flex items-center gap-2.5 font-bold text-white text-sm tracking-wide">
            <Shield className="w-4 h-4 text-cyan-400" />
            <span>CONFIGURE NEW DETONATION TASK</span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* 3-Column Instrumentation Body */}
        <div className="grid grid-cols-3 gap-4 p-5 bg-[#06090F] overflow-y-auto">
          {/* Col 1: Payload */}
          <div className="bg-[#0B0F17] border border-slate-800/80 rounded-md p-4 flex flex-col gap-3.5">
            <div className="text-xs font-bold text-cyan-400 uppercase tracking-wider pb-2 border-b border-slate-800 flex items-center gap-2">
              <Upload className="w-3.5 h-3.5" />
              1. Target Payload & Execution
            </div>

            <div className="border-2 border-dashed border-slate-800 hover:border-cyan-500/60 bg-[#04060A] rounded-md p-6 text-center transition-all cursor-pointer group">
              <Upload className="w-7 h-7 text-cyan-400 mx-auto mb-2 group-hover:scale-110 transition-transform" />
              <p className="text-xs font-semibold text-white">Drag & Drop Sample File</p>
              <p className="text-[10px] text-slate-500 mt-1 font-mono">ELF, PE (.exe, .dll), Script (.sh, .ps1, .bat)</p>
            </div>

            <div>
              <label className="text-[11px] font-semibold text-slate-300 block mb-1">Command Line Arguments</label>
              <input
                type="text"
                value={cmdArgs}
                onChange={(e) => setCmdArgs(e.target.value)}
                className="w-full bg-[#04060A] border border-slate-800 rounded px-2.5 py-1.5 text-xs font-mono text-white outline-none focus:border-cyan-500"
              />
            </div>

            <div>
              <label className="text-[11px] font-semibold text-slate-300 block mb-1">Detonation Timeout</label>
              <input
                type="range"
                min="30"
                max="600"
                value={timeoutSec}
                onChange={(e) => setTimeoutSec(Number(e.target.value))}
                className="w-full accent-cyan-400 cursor-pointer"
              />
              <div className="flex justify-between text-[10px] font-mono text-slate-500 mt-1">
                <span>30s</span>
                <span className="text-cyan-400 font-bold">{timeoutSec}s ({Math.floor(timeoutSec / 60)}m {timeoutSec % 60}s)</span>
                <span>600s</span>
              </div>
            </div>
          </div>

          {/* Col 2: Environment & KVM */}
          <div className="bg-[#0B0F17] border border-slate-800/80 rounded-md p-4 flex flex-col gap-3.5">
            <div className="text-xs font-bold text-cyan-400 uppercase tracking-wider pb-2 border-b border-slate-800 flex items-center gap-2">
              <Cpu className="w-3.5 h-3.5" />
              2. KVM Sandbox Environment
            </div>

            <div className="grid grid-cols-2 gap-2">
              {[
                { id: 'ubuntu', name: '🐧 Ubuntu 24.04', desc: 'Noble Numbat · Linux 6.8' },
                { id: 'win10', name: '🪟 Win 10 x64', desc: 'Enterprise 22H2' },
                { id: 'win11', name: '🪟 Win 11 Pro', desc: 'Build 23H2 (x86_64)' },
                { id: 'alpine', name: '🏔️ Alpine 3.19', desc: 'MicroVM · Fast Boot' },
              ].map((os) => (
                <div
                  key={os.id}
                  onClick={() => setSelectedOs(os.id as any)}
                  className={`p-2.5 rounded border transition-all cursor-pointer flex flex-col gap-1 ${
                    selectedOs === os.id
                      ? 'bg-cyan-500/15 border-cyan-500 text-white shadow-[0_0_8px_rgba(6,182,212,0.25)]'
                      : 'bg-[#0F172A] border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  <span className="font-semibold text-xs">{os.name}</span>
                  <span className="text-[10px] font-mono text-slate-500">{os.desc}</span>
                </div>
              ))}
            </div>

            <div className="mt-1">
              <label className="text-[11px] font-semibold text-slate-300 block mb-1">Hypervisor Acceleration</label>
              <div className="p-2 rounded bg-[#0F172A] border border-slate-800 flex items-center justify-between text-xs">
                <span className="text-slate-300">KVM Virtualization + VirtIO Serial</span>
                <span className="font-mono text-[10px] text-emerald-400 font-bold px-1.5 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30">
                  Active
                </span>
              </div>
            </div>

            <div>
              <label className="text-[11px] font-semibold text-slate-300 block mb-1">Guest RAM Allocation</label>
              <select className="w-full bg-[#04060A] border border-slate-800 rounded px-2.5 py-1.5 text-xs text-slate-300 outline-none">
                <option>4.0 GB RAM (Recommended)</option>
                <option>2.0 GB RAM (Fast Boot)</option>
                <option>8.0 GB RAM (Heavy Workloads)</option>
              </select>
            </div>
          </div>

          {/* Col 3: Network & Deception */}
          <div className="bg-[#0B0F17] border border-slate-800/80 rounded-md p-4 flex flex-col gap-3.5">
            <div className="text-xs font-bold text-cyan-400 uppercase tracking-wider pb-2 border-b border-slate-800 flex items-center gap-2">
              <Network className="w-3.5 h-3.5" />
              3. Network MitM & Deception
            </div>

            <div className="space-y-2">
              {[
                { id: 'mitm', name: 'Transparent MitM Proxy', desc: 'Decrypts TLS/SSL via dynamic CA' },
                { id: 'fakedns', name: 'FakeDNS Sinkhole', desc: 'Simulates offline internet responses' },
                { id: 'airgap', name: 'Host-Only Air-Gap', desc: 'Zero network traffic allowed' },
              ].map((opt) => (
                <div
                  key={opt.id}
                  onClick={() => setRouting(opt.id as any)}
                  className={`p-2 rounded border transition-all cursor-pointer flex items-center justify-between text-xs ${
                    routing === opt.id
                      ? 'bg-cyan-500/10 border-cyan-500 text-white'
                      : 'bg-[#0F172A] border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  <div>
                    <div className="font-semibold">{opt.name}</div>
                    <div className="text-[10px] text-slate-500 font-mono">{opt.desc}</div>
                  </div>
                  <input
                    type="radio"
                    checked={routing === opt.id}
                    onChange={() => {}}
                    className="accent-cyan-400"
                  />
                </div>
              ))}
            </div>

            <div className="pt-2 border-t border-slate-800 flex flex-col gap-2">
              <span className="text-[11px] font-semibold text-purple-400 flex items-center gap-1.5">
                <Key className="w-3 h-3" />
                Inject Deception Honeytokens
              </span>
              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={honeytokens}
                  onChange={(e) => setHoneytokens(e.target.checked)}
                  className="accent-cyan-400"
                />
                Fake AWS & Browser Session Canaries
              </label>
              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input type="checkbox" defaultChecked className="accent-cyan-400" />
                Suricata ET Pro Active Inspection
              </label>
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="h-14 bg-[#0B0F17] border-t border-slate-800/80 px-5 flex items-center justify-end gap-3 flex-shrink-0">
          <button
            onClick={onClose}
            className="px-4 py-1.5 rounded border border-slate-800 text-slate-300 hover:text-white text-xs cursor-pointer"
          >
            Cancel
          </button>
          <button
            onClick={() => {
              onDetonate({ selectedOs, timeoutSec, cmdArgs, routing, honeytokens });
              onClose();
            }}
            className="px-5 py-2 rounded bg-gradient-to-r from-cyan-500 to-sky-600 hover:from-cyan-400 hover:to-sky-500 text-[#03131D] font-bold text-xs flex items-center gap-2 cursor-pointer shadow-[0_0_15px_rgba(6,182,212,0.4)] transition-all"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            <span>DETONATE IN KVM SANDBOX</span>
          </button>
        </div>
      </div>
    </div>
  );
};
