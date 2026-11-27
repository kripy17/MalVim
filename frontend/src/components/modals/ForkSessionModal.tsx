import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { GitFork, Clock, Radio, Terminal, AlertCircle, ArrowRight, Loader2 } from 'lucide-react';

export interface ForkSessionModalProps {
  isOpen: boolean;
  onClose: () => void;
  parentSessionId: string;
  onForkSuccess?: (childSessionId: string, branchName: string) => void;
}

export const ForkSessionModal: React.FC<ForkSessionModalProps> = ({
  isOpen,
  onClose,
  parentSessionId,
  onForkSuccess,
}) => {
  const [branchName, setBranchName] = useState(`branch_${Math.floor(Date.now() / 1000)}`);
  const [strategy, setStrategy] = useState<'time' | 'c2' | 'interactive'>('time');
  const [timeShiftSec, setTimeShiftSec] = useState<number>(3600); // 1 hour
  const [c2Rule, setC2Rule] = useState<string>('kill_switch_disable');
  const [simulatedInput, setSimulatedInput] = useState<string>('');
  const [description, setDescription] = useState<string>('');
  const [isForking, setIsForking] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [forkedChildId, setForkedChildId] = useState<string | null>(null);

  useEffect(() => {
    if (isOpen) {
      setBranchName(`branch_${Math.floor(Date.now() / 1000)}`);
      setForkedChildId(null);
      setError(null);
    }
  }, [isOpen]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    if (isOpen) {
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const handleLaunchFork = async () => {
    if (!branchName.trim()) {
      setError('Branch name cannot be empty');
      return;
    }

    setIsForking(true);
    setError(null);

    const payload: any = {
      branch_name: branchName.trim(),
      time_shift_sec: strategy === 'time' ? Number(timeShiftSec) : 0,
      description: description.trim(),
      simulated_input: simulatedInput.trim(),
    };

    if (strategy === 'c2') {
      payload.c2_responder_rule = {
        rule_type: c2Rule,
        response_data: c2Rule === 'kill_switch_disable' ? 'DOMAIN_NOT_FOUND' : 'EXECUTE_PAYLOAD_STAGE2',
      };
    }

    try {
      const res = await fetch(`/api/v1/sessions/${parentSessionId}/fork`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      if (!res.ok) {
        const errJson = await res.json().catch(() => ({}));
        throw new Error(errJson.detail || `Failed to fork session: ${res.statusText}`);
      }

      const data = await res.json();
      const childId = data.child_session_id;
      setForkedChildId(childId);
      if (onForkSuccess) {
        onForkSuccess(childId, branchName);
      }
    } catch (err: any) {
      setError(err.message || 'An unexpected error occurred while branching session');
    } finally {
      setIsForking(false);
    }
  };

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="fork-session-modal-title"
      className="fixed inset-0 bg-black/80 backdrop-blur-md flex items-center justify-center z-[1000] p-4 select-none animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[620px] bg-[#030712] border border-cyan-500/30 rounded-2xl shadow-2xl shadow-cyan-950/40 flex flex-col overflow-hidden font-mono text-slate-200 animate-in zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="h-12 bg-[#071322] border-b border-[#143554] flex items-center justify-between px-5 text-sm font-bold text-white flex-shrink-0">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-xl bg-purple-500/15 border border-purple-500/30 flex items-center justify-center text-purple-300">
              <GitFork className="w-4 h-4 text-purple-400" />
            </div>
            <span id="fork-session-modal-title">Fork Detonation Session</span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg cursor-pointer px-1.5 py-0.5 rounded hover:bg-slate-800 transition-colors"
            aria-label="Close"
          >
            &times;
          </button>
        </div>

        {/* Content Body */}
        <div className="p-5 flex flex-col gap-4 text-xs font-sans">
          {error && (
            <div className="p-3 bg-rose-950/40 border border-rose-500/50 rounded flex items-center gap-2 text-rose-300 text-[11px] font-mono">
              <AlertCircle className="w-4 h-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          {forkedChildId ? (
            <div className="p-4 bg-emerald-950/40 border border-emerald-500/50 rounded flex flex-col gap-3 font-mono text-xs">
              <div className="flex items-center gap-2 text-emerald-400 font-bold">
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
                <span>Fork Created: {forkedChildId}</span>
              </div>
              <p className="text-slate-300 text-[11px] font-sans">
                Child branch overlay successfully chained to parent disk snapshot with inherited telemetry up to timestamp T.
              </p>
              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  onClick={onClose}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] cursor-pointer"
                >
                  Stay in Parent
                </button>
                <a
                  href={`/sandbox?session=${forkedChildId}`}
                  className="px-3 py-1.5 rounded bg-[#00b4d8] hover:bg-[#3bc8f4] text-[#03131D] font-bold text-[11px] flex items-center gap-1 cursor-pointer transition-colors shadow-lg"
                >
                  <span>Switch to Branch</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </a>
              </div>
            </div>
          ) : (
            <>
              {/* Branch Name Input */}
              <div className="flex flex-col gap-1.5">
                <label className="text-[#799ab8] text-[10.5px] uppercase font-bold font-mono">
                  Branch Name / Identifier
                </label>
                <input
                  type="text"
                  value={branchName}
                  onChange={(e) => setBranchName(e.target.value)}
                  placeholder="e.g. sleep_bypass_30d"
                  className="px-3 py-2 bg-[#040c14] border border-[#143554] rounded text-white font-mono text-xs focus:border-[#00b4d8] focus:outline-none"
                />
              </div>

              {/* Fork Exploration Strategy Selector */}
              <div className="flex flex-col gap-1.5">
                <span className="text-[#799ab8] text-[10.5px] uppercase font-bold font-mono">
                  Branching Exploration Strategy
                </span>
                <div className="grid grid-cols-3 gap-2">
                  <button
                    type="button"
                    onClick={() => setStrategy('time')}
                    className={`p-2.5 rounded border text-left flex flex-col gap-1 transition-colors cursor-pointer ${
                      strategy === 'time'
                        ? 'bg-[#00b4d8]/15 border-[#00b4d8] text-white shadow-sm'
                        : 'bg-[#040c14] border-[#143554] text-slate-400 hover:border-slate-500'
                    }`}
                  >
                    <div className="flex items-center gap-1.5 font-bold text-[11.5px]">
                      <Clock className="w-3.5 h-3.5 text-[#00b4d8]" />
                      <span>Time Fast-Forward</span>
                    </div>
                    <span className="text-[10px] text-slate-400">
                      Jump clock forward to trigger delayed sleep evasion routines.
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() => setStrategy('c2')}
                    className={`p-2.5 rounded border text-left flex flex-col gap-1 transition-colors cursor-pointer ${
                      strategy === 'c2'
                        ? 'bg-[#00b4d8]/15 border-[#00b4d8] text-white shadow-sm'
                        : 'bg-[#040c14] border-[#143554] text-slate-400 hover:border-slate-500'
                    }`}
                  >
                    <div className="flex items-center gap-1.5 font-bold text-[11.5px]">
                      <Radio className="w-3.5 h-3.5 text-amber-400" />
                      <span>C2 Injection</span>
                    </div>
                    <span className="text-[10px] text-slate-400">
                      Inject simulated tasking or kill-switch responses into child sink.
                    </span>
                  </button>

                  <button
                    type="button"
                    onClick={() => setStrategy('interactive')}
                    className={`p-2.5 rounded border text-left flex flex-col gap-1 transition-colors cursor-pointer ${
                      strategy === 'interactive'
                        ? 'bg-[#00b4d8]/15 border-[#00b4d8] text-white shadow-sm'
                        : 'bg-[#040c14] border-[#143554] text-slate-400 hover:border-slate-500'
                    }`}
                  >
                    <div className="flex items-center gap-1.5 font-bold text-[11.5px]">
                      <Terminal className="w-3.5 h-3.5 text-emerald-400" />
                      <span>Interactive Fork</span>
                    </div>
                    <span className="text-[10px] text-slate-400">
                      Independent copy-on-write live sandbox clone from current timestamp.
                    </span>
                  </button>
                </div>
              </div>

              {/* Strategy Details Config */}
              {strategy === 'time' && (
                <div className="p-3 bg-[#040c14] border border-[#143554] rounded flex flex-col gap-2">
                  <div className="flex items-center justify-between text-[11px] font-mono">
                    <span className="text-slate-300">Fast-Forward Increment:</span>
                    <span className="text-[#00b4d8] font-bold">
                      {timeShiftSec < 86400
                        ? `+${timeShiftSec / 3600} Hour(s)`
                        : `+${timeShiftSec / 86400} Day(s)`}
                    </span>
                  </div>
                  <div className="grid grid-cols-4 gap-2">
                    {[
                      { label: '+1 Hour', val: 3600 },
                      { label: '+1 Day', val: 86400 },
                      { label: '+7 Days', val: 604800 },
                      { label: '+30 Days', val: 2592000 },
                    ].map((preset) => (
                      <button
                        key={preset.val}
                        type="button"
                        onClick={() => setTimeShiftSec(preset.val)}
                        className={`py-1 text-[11px] font-mono rounded border cursor-pointer ${
                          timeShiftSec === preset.val
                            ? 'bg-[#00b4d8] text-black font-bold border-[#00b4d8]'
                            : 'bg-[#071524] border-[#143554] text-slate-300 hover:border-slate-400'
                        }`}
                      >
                        {preset.label}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {strategy === 'c2' && (
                <div className="p-3 bg-[#040c14] border border-[#143554] rounded flex flex-col gap-2">
                  <span className="text-slate-300 font-mono text-[11px]">Synthetic C2 Response Action:</span>
                  <select
                    value={c2Rule}
                    onChange={(e) => setC2Rule(e.target.value)}
                    className="px-2.5 py-1.5 bg-[#071524] border border-[#143554] rounded text-white font-mono text-xs focus:border-[#00b4d8] focus:outline-none"
                  >
                    <option value="kill_switch_disable">Simulate Killswitch (Sinkhole/NXDOMAIN response)</option>
                    <option value="stage2_download">Trigger Stage-2 Payload Delivery</option>
                    <option value="ransomware_key_ack">Acknowledge Key Registration (Trigger Encryption)</option>
                  </select>
                </div>
              )}

              {/* Description Input */}
              <div className="flex flex-col gap-1.5">
                <label className="text-[#799ab8] text-[10.5px] uppercase font-bold font-mono">
                  Branch Hypothesis / Notes
                </label>
                <textarea
                  rows={2}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Optional analyst notes explaining purpose of this branch..."
                  className="px-3 py-1.5 bg-[#040c14] border border-[#143554] rounded text-white font-sans text-xs focus:border-[#00b4d8] focus:outline-none resize-none"
                />
              </div>

              {/* Actions Footer */}
              <div className="flex items-center justify-between pt-2 border-t border-[#143554]">
                <span className="text-[10px] font-mono text-slate-500">
                  Parent overlay remains immutable. Zero data copy.
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={onClose}
                    className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    disabled={isForking}
                    onClick={handleLaunchFork}
                    className="px-4 py-1.5 rounded bg-[#00b4d8] hover:bg-[#3bc8f4] disabled:opacity-50 text-[#03131D] font-bold text-xs flex items-center gap-1.5 cursor-pointer shadow-md transition-all"
                  >
                    {isForking ? (
                      <>
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        <span>Forking...</span>
                      </>
                    ) : (
                      <>
                        <GitFork className="w-3.5 h-3.5" />
                        <span>Launch Child Fork</span>
                      </>
                    )}
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>,
    document.body
  );
};
