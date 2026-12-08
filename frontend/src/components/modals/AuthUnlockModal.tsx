import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { ShieldCheck, Lock, KeyRound, LogOut, AlertTriangle, CheckCircle2 } from 'lucide-react';
import {
  exchangeApiKeyForToken,
  getAuthState,
  logoutAuthSession,
  type AuthState,
} from '../../utils/authClient';

export interface AuthUnlockModalProps {
  isOpen: boolean;
  onClose: () => void;
  onAuthenticated?: (state: AuthState) => void;
  reason?: string;
}

export const AuthUnlockModal: React.FC<AuthUnlockModalProps> = ({
  isOpen,
  onClose,
  onAuthenticated,
  reason,
}) => {
  const [apiKeyInput, setApiKeyInput] = useState('');
  const [userIdInput, setUserIdInput] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [authState, setAuthState] = useState<AuthState>(() => getAuthState());

  useEffect(() => {
    if (isOpen) {
      setAuthState(getAuthState());
      setErrorMsg(null);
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

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const key = apiKeyInput.trim();
    if (!key) {
      setErrorMsg('Please enter an API Key to authenticate.');
      return;
    }

    setIsSubmitting(true);
    setErrorMsg(null);

    const result = await exchangeApiKeyForToken(key, userIdInput.trim() || undefined);
    setIsSubmitting(false);

    if (!result.ok) {
      setErrorMsg(result.error || 'Authentication failed');
      return;
    }

    const updated = getAuthState();
    setAuthState(updated);
    setApiKeyInput('');
    onAuthenticated?.(updated);
    onClose();
  };

  const handleLogout = async () => {
    const nextState = await logoutAuthSession();
    setAuthState(nextState);
    setApiKeyInput('');
    setErrorMsg(null);
  };

  return createPortal(
    <div
      id="modal-auth-unlock"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-unlock-modal-title"
      className="fixed inset-0 bg-black/80 backdrop-blur-md flex items-center justify-center z-[1100] p-4 select-none animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[480px] bg-[#030712] border border-cyan-500/30 rounded-2xl shadow-2xl shadow-cyan-950/40 flex flex-col overflow-hidden font-mono text-slate-200 animate-in zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="h-12 bg-[#071322] border-b border-[#143554] flex items-center justify-between px-5 text-sm font-bold text-white flex-shrink-0">
          <div className="flex items-center gap-2.5">
            <div
              className={`w-8 h-8 rounded-xl border flex items-center justify-center ${
                authState.isAuthenticated
                  ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-400'
                  : 'bg-amber-500/15 border-amber-500/30 text-amber-400'
              }`}
            >
              {authState.isAuthenticated ? (
                <ShieldCheck className="w-4 h-4" />
              ) : (
                <Lock className="w-4 h-4" />
              )}
            </div>
            <span id="auth-unlock-modal-title">OpenWare RBAC Authentication</span>
          </div>
          <button
            type="button"
            id="btn-auth-modal-close"
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg cursor-pointer px-1.5 py-0.5 rounded hover:bg-slate-800 transition-colors"
            aria-label="Close"
          >
            &times;
          </button>
        </div>

        {/* Body */}
        <form onSubmit={handleSubmit} className="p-5 flex flex-col gap-4 text-xs font-sans">
          {reason && !authState.isAuthenticated && (
            <div className="px-3 py-2 rounded-xl bg-amber-950/30 border border-amber-500/30 text-amber-200 flex items-start gap-2 font-mono text-[11px]">
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <span>{reason}</span>
            </div>
          )}

          {authState.isAuthenticated ? (
            <div className="p-3.5 rounded-xl bg-emerald-950/20 border border-emerald-500/30 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <div>
                  <div className="font-mono font-bold text-emerald-300 text-xs uppercase">
                    Session Unlocked ({authState.role || 'analyst'})
                  </div>
                  <div className="font-mono text-[10.5px] text-slate-400">
                    Identity: {authState.userId || 'soc_user'} · Mode: {authState.mode.toUpperCase()}
                  </div>
                </div>
              </div>
              <button
                type="button"
                id="btn-auth-logout"
                onClick={handleLogout}
                className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-rose-950/40 hover:bg-rose-900/50 border border-rose-500/40 text-rose-300 font-mono text-[11px] font-bold cursor-pointer transition-colors"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Lock</span>
              </button>
            </div>
          ) : (
            <p className="text-slate-400 text-[12px] leading-relaxed">
              Protected SOC actions require an authenticated Analyst or Admin API key. Keys are exchanged via <code className="text-cyan-400 font-mono">/api/v1/system/token</code> for a signed <code className="text-cyan-400 font-mono">HttpOnly</code> session cookie without persisting secrets in browser storage.
            </p>
          )}

          <div className="space-y-1.5">
            <label htmlFor="input-auth-api-key" className="block text-[10.5px] font-mono uppercase tracking-wider text-slate-400 font-bold">
              API Key
            </label>
            <div className="relative">
              <KeyRound className="w-3.5 h-3.5 text-cyan-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="input-auth-api-key"
                type="password"
                value={apiKeyInput}
                onChange={(e) => setApiKeyInput(e.target.value)}
                placeholder="Enter Analyst, Admin, or scoped ow_live_... key"
                autoFocus
                className="w-full bg-[#06121f] border border-[#143554] focus:border-cyan-400 rounded-xl pl-9 pr-3 py-2.5 font-mono text-xs text-slate-100 placeholder-slate-500 outline-none transition-colors"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="input-auth-user-id" className="block text-[10.5px] font-mono uppercase tracking-wider text-slate-400 font-bold">
              Operator Handle (Optional)
            </label>
            <input
              id="input-auth-user-id"
              type="text"
              value={userIdInput}
              onChange={(e) => setUserIdInput(e.target.value)}
              placeholder="e.g. soc_analyst_01"
              className="w-full bg-[#06121f] border border-[#143554] focus:border-cyan-400 rounded-xl px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 outline-none transition-colors"
            />
          </div>

          {errorMsg && (
            <div
              id="auth-unlock-error"
              className="px-3 py-2 rounded-xl bg-rose-950/40 border border-rose-500/40 text-rose-300 font-mono text-[11px] flex items-center gap-2"
            >
              <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-rose-400" />
              <span>{errorMsg}</span>
            </div>
          )}

          {/* Footer Buttons */}
          <div className="pt-2 border-t border-[#143554] flex items-center justify-between font-mono">
            <button
              type="button"
              onClick={onClose}
              className="text-slate-400 hover:text-white text-xs px-3 py-1.5 rounded-lg hover:bg-slate-800/60 cursor-pointer transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              id="btn-auth-unlock-submit"
              disabled={isSubmitting}
              className="bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-black font-bold text-xs px-4 py-2 rounded-xl cursor-pointer transition-colors shadow-[0_0_15px_rgba(6,182,212,0.3)] flex items-center gap-1.5"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>{isSubmitting ? 'Authenticating...' : authState.isAuthenticated ? 'Switch Identity' : 'Unlock Session'}</span>
            </button>
          </div>
        </form>
      </div>
    </div>,
    document.body
  );
};
