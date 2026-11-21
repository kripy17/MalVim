import React, { Component, ErrorInfo, ReactNode } from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';

interface Props {
  name?: string;
  children: ReactNode;
  onReset?: () => void;
}

interface State {
  hasError: boolean;
  error: Error | null;
}

export class PanelErrorBoundary extends Component<Props, State> {
  public state: State = {
    hasError: false,
    error: null,
  };

  public static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error };
  }

  public componentDidCatch(error: Error, errorInfo: ErrorInfo): void {
    console.warn(`[OpenWare PanelErrorBoundary] Fault in "${this.props.name || 'Component'}":`, error, errorInfo);
  }

  public handleRetry = (): void => {
    if (this.props.onReset) {
      this.props.onReset();
    }
    this.setState({ hasError: false, error: null });
  };

  public render(): ReactNode {
    if (this.state.hasError) {
      const panelName = this.props.name || 'Forensic Panel';
      return (
        <div className="h-full w-full min-h-[140px] flex flex-col items-center justify-center p-4 bg-[#060b13]/80 border border-[#ff3d71]/30 rounded-xl text-slate-300 font-mono text-xs select-none m-1">
          <div className="flex items-center gap-2.5 text-[#ff3d71] font-semibold mb-2">
            <AlertCircle className="w-5 h-5 shrink-0" />
            <span>{panelName} Rendering Fault</span>
          </div>
          <p className="text-[11px] text-slate-400 text-center max-w-md mb-3 px-2">
            Isolated error in this view prevented rendering. Other cockpit panels remain active.
          </p>
          {this.state.error && (
            <div className="bg-[#0b1726] border border-[#1a3654] rounded px-3 py-1.5 text-[10px] text-rose-300/90 max-w-lg truncate mb-3">
              {this.state.error.message || 'Render failure'}
            </div>
          )}
          <button
            type="button"
            onClick={this.handleRetry}
            className="px-3.5 py-1.5 bg-[#00b4d8]/15 hover:bg-[#00b4d8]/25 border border-[#00b4d8]/40 hover:border-[#00b4d8] text-[#00b4d8] rounded-lg text-xs font-semibold flex items-center gap-1.5 transition-all cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Retry Component</span>
          </button>
        </div>
      );
    }

    return this.props.children;
  }
}
