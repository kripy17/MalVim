import React, { Component, ErrorInfo, ReactNode } from 'react';
import { AlertTriangle, RefreshCw, Home, Terminal } from 'lucide-react';

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  error: Error | null;
  errorInfo: ErrorInfo | null;
}

export class AppErrorBoundary extends Component<Props, State> {
  public state: State = {
    hasError: false,
    error: null,
    errorInfo: null,
  };

  public static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error, errorInfo: null };
  }

  public componentDidCatch(error: Error, errorInfo: ErrorInfo): void {
    console.error('[OpenWare AppErrorBoundary] Caught unhandled rendering error:', error, errorInfo);
    this.setState({ error, errorInfo });
  }

  private handleReload = (): void => {
    window.location.reload();
  };

  private handleResetAndGoVault = (): void => {
    try {
      localStorage.clear();
      sessionStorage.clear();
    } catch {
      // storage unavailable
    }
    window.location.href = '/vault';
  };

  public render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="h-screen w-screen bg-[#060b13] text-slate-200 flex flex-col items-center justify-center p-6 select-none font-sans">
          <div className="max-w-xl w-full bg-[#0b1726] border border-[#ff3d71]/40 rounded-2xl p-8 shadow-2xl shadow-black/80 flex flex-col gap-6 backdrop-blur-md">
            <div className="flex items-center gap-4">
              <div className="w-14 h-14 rounded-xl bg-[#ff3d71]/10 border border-[#ff3d71]/30 flex items-center justify-center text-[#ff3d71] shrink-0 shadow-lg shadow-[#ff3d71]/10">
                <AlertTriangle className="w-8 h-8 animate-pulse" />
              </div>
              <div className="flex flex-col">
                <span className="font-mono text-xs uppercase tracking-wider text-[#ff3d71] font-bold">
                  Zero-Crash Fault Isolation
                </span>
                <h1 className="text-xl font-bold text-white tracking-tight">
                  OpenWare UI Recovery
                </h1>
                <p className="text-xs text-slate-400 mt-1">
                  An unexpected React render exception occurred. The application shell was safely contained.
                </p>
              </div>
            </div>

            {/* Error Message Box */}
            <div className="bg-[#060b13] border border-[#1a3654] rounded-xl p-4 font-mono text-xs flex flex-col gap-2">
              <div className="flex items-center gap-2 text-rose-400 font-semibold">
                <Terminal className="w-4 h-4 shrink-0" />
                <span className="break-all">{this.state.error?.name || 'Error'}: {this.state.error?.message || 'Unknown render failure'}</span>
              </div>
              {this.state.error?.stack && (
                <details className="mt-2 text-slate-500 text-[11px] cursor-pointer">
                  <summary className="hover:text-slate-300 transition-colors">Component Stack Trace</summary>
                  <pre className="mt-2 max-h-44 overflow-y-auto custom-scrollbar p-2 bg-black/50 rounded border border-slate-800 whitespace-pre-wrap text-[10px] text-slate-400">
                    {this.state.error.stack}
                    {this.state.errorInfo?.componentStack}
                  </pre>
                </details>
              )}
            </div>

            {/* Action Buttons */}
            <div className="flex items-center justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={this.handleResetAndGoVault}
                className="px-4 py-2.5 rounded-xl bg-slate-800/80 hover:bg-slate-700/80 border border-slate-700 text-slate-300 text-xs font-mono font-medium flex items-center gap-2 cursor-pointer transition-all"
              >
                <Home className="w-4 h-4" />
                <span>Reset Local Storage & Return to Vault</span>
              </button>
              <button
                type="button"
                onClick={this.handleReload}
                className="px-5 py-2.5 rounded-xl bg-[#00b4d8] hover:bg-[#00b4d8]/90 active:bg-[#0096c7] text-[#060b13] text-xs font-mono font-bold flex items-center gap-2 shadow-lg shadow-[#00b4d8]/20 cursor-pointer transition-all"
              >
                <RefreshCw className="w-4 h-4" />
                <span>Reload Application</span>
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
