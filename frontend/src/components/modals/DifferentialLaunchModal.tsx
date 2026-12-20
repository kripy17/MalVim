import React, { useState, useEffect } from 'react';
import {
  X,
  Split,
  Play,
  Layers,
  Shield,
  Globe,
  Lock,
  AlertTriangle,
  CheckCircle,
  Clock,
  Sparkles,
} from 'lucide-react';

interface VaultSampleOption {
  sha256: string;
  name: string;
  score: number;
}

interface DifferentialLaunchModalProps {
  isOpen: boolean;
  onClose: () => void;
  onLaunched: (sessionAId: string, sessionBId: string) => void;
  vaultSamples?: VaultSampleOption[];
}

const PROFILE_OPTIONS = [
  { id: 'linux_ubuntu', label: 'Linux Ubuntu 22.04 LTS', category: 'Linux' },
  { id: 'linux_alpine', label: 'Alpine Linux 3.19 (Minimal)', category: 'Linux' },
  { id: 'windows_10', label: 'Windows 10 Pro x64 (Standard User)', category: 'Windows' },
  { id: 'windows_11', label: 'Windows 11 Enterprise (Defender Active)', category: 'Windows' },
  { id: 'windows_10_us_admin', label: 'Windows 10 (Elevated Admin · en-US)', category: 'Privilege Gating' },
  { id: 'windows_10_cis', label: 'Windows 10 (CIS / Russian Locale 0x0419)', category: 'Geofencing' },
  { id: 'air_gapped_isolated', label: 'Air-Gapped Isolation (Offline Sinks)', category: 'Network Gating' },
];

export const DifferentialLaunchModal: React.FC<DifferentialLaunchModalProps> = ({
  isOpen,
  onClose,
  onLaunched,
  vaultSamples = [],
}) => {
  const [selectedSha256, setSelectedSha256] = useState<string>('');
  const [customSha256, setCustomSha256] = useState<string>('');
  const [profileA, setProfileA] = useState<string>('linux_alpine');
  const [profileB, setProfileB] = useState<string>('linux_ubuntu');
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (vaultSamples.length > 0 && !selectedSha256) {
      setSelectedSha256(vaultSamples[0].sha256);
    }
  }, [vaultSamples, selectedSha256]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isOpen) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const targetSha = customSha256.trim() || selectedSha256;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetSha) {
      setError('Please select or enter a sample SHA-256 digest.');
      return;
    }
    if (profileA === profileB) {
      setError('Environment A and Environment B must be distinct profiles.');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const res = await fetch('/api/v1/sessions/differential_detonate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sample_sha256: targetSha,
          profile_a: profileA,
          profile_b: profileB,
          auto_start: true,
        }),
      });

      if (!res.ok) {
        const errJson = await res.json().catch(() => ({}));
        throw new Error(errJson.detail || `Server responded with HTTP ${res.status}`);
      }

      const data = await res.json();
      onLaunched(data.session_a_id, data.session_b_id);
      onClose();
    } catch (err: any) {
      setError(err.message || 'Failed to queue differential detonation');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      id="modal-differential-launch-overlay"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md animate-in fade-in duration-150"
    >
      <div
        id="modal-differential-launch"
        className="w-full max-w-2xl bg-[#030712] border border-cyan-500/30 rounded-2xl shadow-2xl shadow-cyan-950/40 text-slate-200 overflow-hidden flex flex-col max-h-[90vh] animate-in zoom-in-95 duration-150"
      >
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-cyan-500/20 bg-slate-950/60">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              <Split className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-white flex items-center gap-2">
                <span>Launch Differential Detonation</span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 uppercase tracking-wider">
                  Multi-Env
                </span>
              </h2>
              <p className="text-xs text-slate-400">
                Execute parallel sandbox detonations to detect geofencing, privilege gates & anti-analysis
              </p>
            </div>
          </div>
          <button
            id="btn-close-differential-launch"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/80 transition-colors cursor-pointer"
            title="Close (Esc)"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="p-6 overflow-y-auto space-y-5">
          {error && (
            <div className="p-3 bg-rose-950/40 border border-rose-500/50 rounded-xl flex items-center gap-2 text-rose-300 text-xs font-mono">
              <AlertTriangle className="w-4 h-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          {/* Sample Selection */}
          <div className="space-y-2">
            <label className="text-xs font-mono font-bold text-slate-300 flex items-center gap-2">
              <Layers className="w-3.5 h-3.5 text-cyan-400" />
              <span>Target Payload / Sample Selection</span>
            </label>

            {vaultSamples.length > 0 && (
              <div className="space-y-1.5">
                <select
                  id="select-diff-vault-sample"
                  value={selectedSha256}
                  onChange={(e) => {
                    setSelectedSha256(e.target.value);
                    setCustomSha256('');
                  }}
                  className="w-full bg-slate-900/60 border border-slate-700/80 rounded-xl px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500/60 cursor-pointer"
                >
                  <option value="" disabled>Select from Threat Vault...</option>
                  {vaultSamples.map((s) => (
                    <option key={s.sha256} value={s.sha256}>
                      {s.name} ({s.sha256.substring(0, 16)}...) · Score: {s.score}pts
                    </option>
                  ))}
                </select>
                <div className="text-[11px] text-slate-500 font-mono text-center">— OR ENTER CUSTOM SHA-256 —</div>
              </div>
            )}

            <input
              id="input-diff-custom-sha256"
              type="text"
              value={customSha256}
              onChange={(e) => setCustomSha256(e.target.value)}
              placeholder="e.g. 4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"
              className="w-full bg-slate-900/60 border border-slate-700/80 rounded-xl px-3 py-2 text-xs font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-cyan-500/60"
            />
          </div>

          {/* Environments Comparison Grid */}
          <div className="grid grid-cols-2 gap-4">
            {/* Environment A */}
            <div className="bg-slate-950/40 border border-emerald-500/30 rounded-xl p-4 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono font-bold text-emerald-400 flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-full bg-emerald-400" />
                  Environment Profile A (Baseline)
                </span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-emerald-950/60 text-emerald-300 border border-emerald-500/30">
                  Target A
                </span>
              </div>

              <select
                id="select-diff-profile-a"
                value={profileA}
                onChange={(e) => setProfileA(e.target.value)}
                className="w-full bg-slate-900/80 border border-emerald-500/40 rounded-lg px-2.5 py-1.5 text-xs font-mono text-emerald-200 focus:outline-none cursor-pointer"
              >
                {PROFILE_OPTIONS.map((p) => (
                  <option key={p.id} value={p.id} className="bg-slate-950 text-slate-200">
                    {p.label} [{p.category}]
                  </option>
                ))}
              </select>

              <div className="text-[11px] text-slate-400 font-mono">
                Used as the primary baseline or reference environment for comparison.
              </div>
            </div>

            {/* Environment B */}
            <div className="bg-slate-950/40 border border-amber-500/30 rounded-xl p-4 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono font-bold text-amber-400 flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-full bg-amber-400" />
                  Environment Profile B (Adversarial)
                </span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-950/60 text-amber-300 border border-amber-500/30">
                  Target B
                </span>
              </div>

              <select
                id="select-diff-profile-b"
                value={profileB}
                onChange={(e) => setProfileB(e.target.value)}
                className="w-full bg-slate-900/80 border border-amber-500/40 rounded-lg px-2.5 py-1.5 text-xs font-mono text-amber-200 focus:outline-none cursor-pointer"
              >
                {PROFILE_OPTIONS.map((p) => (
                  <option key={p.id} value={p.id} className="bg-slate-950 text-slate-200">
                    {p.label} [{p.category}]
                  </option>
                ))}
              </select>

              <div className="text-[11px] text-slate-400 font-mono">
                Adversarial or restricted profile to test evasion, geofencing, or gating.
              </div>
            </div>
          </div>

          {/* Quick Preset Detonation Combinations */}
          <div className="space-y-1.5">
            <span className="text-[11px] font-mono font-bold text-slate-400 uppercase tracking-wider">
              Quick Evasion Presets:
            </span>
            <div className="flex flex-wrap gap-2 text-[11px] font-mono">
              <button
                type="button"
                onClick={() => {
                  setProfileA('linux_alpine');
                  setProfileB('linux_ubuntu');
                }}
                className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-cyan-300 hover:text-white transition-colors cursor-pointer"
              >
                🐧 Alpine vs Ubuntu Parity
              </button>
              <button
                type="button"
                onClick={() => {
                  setProfileA('windows_10_us_admin');
                  setProfileB('windows_10_cis');
                }}
                className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-cyan-300 hover:text-white transition-colors cursor-pointer"
              >
                🌐 US vs CIS Geofencing
              </button>
              <button
                type="button"
                onClick={() => {
                  setProfileA('windows_10_us_admin');
                  setProfileB('windows_10');
                }}
                className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-cyan-300 hover:text-white transition-colors cursor-pointer"
              >
                🛡️ Admin vs Standard Privilege
              </button>
              <button
                type="button"
                onClick={() => {
                  setProfileA('windows_11');
                  setProfileB('air_gapped_isolated');
                }}
                className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-cyan-300 hover:text-white transition-colors cursor-pointer"
              >
                🔌 Egress-Gated vs Air-Gapped
              </button>
            </div>
          </div>

          {/* Footer Actions */}
          <div className="flex items-center justify-end gap-3 pt-3 border-t border-slate-800/80">
            <button
              type="button"
              onClick={onClose}
              disabled={loading}
              className="px-4 py-2 rounded-xl text-xs font-mono text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
            >
              Cancel
            </button>

            <button
              id="btn-submit-differential-launch"
              type="submit"
              disabled={loading || !targetSha}
              className="px-5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-bold text-xs font-mono flex items-center gap-2 cursor-pointer shadow-lg shadow-cyan-950/50 transition-all"
            >
              {loading ? (
                <>
                  <Clock className="w-4 h-4 animate-spin" />
                  <span>Queueing Detonations...</span>
                </>
              ) : (
                <>
                  <Play className="w-4 h-4 fill-current" />
                  <span>Execute Differential Detonations</span>
                </>
              )}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
