import React, { useEffect, useRef, useState, useCallback, useMemo } from 'react';
import {
  Monitor,
  Maximize2,
  Minimize2,
  Keyboard,
  Camera,
  PlusCircle,
  Layers,
  RefreshCw,
  Wifi,
  Terminal,
  AlertCircle,
  Check,
  UploadCloud,
  CheckCircle2,
  FileUp,
} from 'lucide-react';
import RFB from '@novnc/novnc';

interface VncDeckProps {
  vncUrl: string;
  isAirGapped: boolean;
  timeRemainingSec: number;
  onExtendTime: () => void;
  onScreenshotTriggered?: (canvas: HTMLCanvasElement | null) => void;
  sessionId?: string;
  connectionMode?: 'demo' | 'live_ws';
  timeTravelTime?: number | null;
  keyframes?: Array<{
    index?: number;
    relative_sec: number;
    label?: string;
    data_uri?: string;
    data_url?: string;
  }>;
  onReturnToLive?: () => void;
  osProfile?: string;
}

export const VncDeck: React.FC<VncDeckProps> = ({
  vncUrl,
  isAirGapped,
  timeRemainingSec,
  onExtendTime,
  onScreenshotTriggered,
  sessionId,
  connectionMode = 'live_ws',
  timeTravelTime = null,
  keyframes = [],
  onReturnToLive,
  osProfile,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const rfbRef = useRef<any>(null);
  const retryTimeoutRef = useRef<number | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [connectionStatus, setConnectionStatus] = useState<
    'disconnected' | 'connecting' | 'connected'
  >('disconnected');
  const [scaleMode, setScaleMode] = useState<'fit' | 'native'>('fit');
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [screenshotSuccess, setScreenshotSuccess] = useState(false);
  const [retryAttempt, setRetryAttempt] = useState<number>(0);
  const [isDragging, setIsDragging] = useState(false);
  const [isInjecting, setIsInjecting] = useState(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const activeKeyframe = useMemo(() => {
    if (timeTravelTime === null || !keyframes || keyframes.length === 0) return null;
    return keyframes.reduce((prev, curr) =>
      Math.abs(curr.relative_sec - timeTravelTime) < Math.abs(prev.relative_sec - timeTravelTime)
        ? curr
        : prev
    );
  }, [timeTravelTime, keyframes]);

  const injectFile = async (file: File) => {
    setIsInjecting(true);
    const isWindows = osProfile && osProfile.toLowerCase().includes('win');
    const defaultDest = isWindows
      ? `C:\\Users\\malvim\\AppData\\Local\\Temp\\${file.name}`
      : `/tmp/${file.name}`;
    try {
      if (sessionId && connectionMode === 'live_ws') {
        const formData = new FormData();
        formData.append('file', file);
        formData.append('dest_path', defaultDest);
        const res = await fetch(`/api/v1/sessions/${sessionId}/inject_file`, {
          method: 'POST',
          body: formData,
        });
        if (!res.ok) {
          throw new Error(`Upload failed HTTP ${res.status}`);
        }
      }
      setToastMessage(`File injected to ${defaultDest}`);
      setTimeout(() => setToastMessage(null), 3500);
    } catch (err: any) {
      setToastMessage(`Failed injecting ${file.name}`);
      setTimeout(() => setToastMessage(null), 3500);
    } finally {
      setIsInjecting(false);
      setIsDragging(false);
    }
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(true);
  };

  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.currentTarget.contains(e.relatedTarget as Node)) return;
    setIsDragging(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      injectFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files.length > 0) {
      injectFile(e.target.files[0]);
      e.target.value = '';
    }
  };

  // Connect to real QEMU RFB VNC WebSocket with auto-retry while VM boots
  const connectRFB = useCallback((isRetry = false) => {
    if (!containerRef.current) return;
    if (!vncUrl || !vncUrl.startsWith('ws')) {
      setConnectionStatus('disconnected');
      return;
    }

    if (!isRetry) {
      setRetryAttempt(0);
    }

    if (retryTimeoutRef.current) {
      clearTimeout(retryTimeoutRef.current);
      retryTimeoutRef.current = null;
    }

    // Clean up any existing RFB connection
    if (rfbRef.current) {
      try {
        rfbRef.current.disconnect();
      } catch {
        // ignore
      }
      rfbRef.current = null;
    }

    // Clear old container DOM nodes
    containerRef.current.innerHTML = '';

    try {
      setConnectionStatus('connecting');
      setErrorMessage(null);

      const rfb = new (RFB as any)(containerRef.current, vncUrl, {
        wsProtocols: ['binary'],
      });

      rfb.scaleViewport = scaleMode === 'fit';
      rfb.resizeSession = false;
      rfb.clipViewport = false;
      rfb.focusOnClick = true;

      rfb.addEventListener('connect', () => {
        setConnectionStatus('connected');
        setErrorMessage(null);
        setRetryAttempt(0);
      });

      rfb.addEventListener('disconnect', (e: any) => {
        rfbRef.current = null;
        setRetryAttempt((prev) => {
          if (prev < 15) {
            setConnectionStatus('connecting');
            retryTimeoutRef.current = window.setTimeout(() => {
              connectRFB(true);
            }, 500);
            return prev + 1;
          }
          setConnectionStatus('disconnected');
          if (e?.detail?.clean === false) {
            setErrorMessage('VNC connection closed by hypervisor.');
          }
          return prev;
        });
      });

      rfb.addEventListener('securityfailure', () => {
        setConnectionStatus('disconnected');
        setErrorMessage('RFB security negotiation failed.');
      });

      rfbRef.current = rfb;
    } catch (err: any) {
      setConnectionStatus('disconnected');
      setErrorMessage(err?.message || 'Failed to initialize RFB client.');
    }
  }, [vncUrl, scaleMode]);

  useEffect(() => {
    if (vncUrl && vncUrl.startsWith('ws') && sessionId && sessionId !== 'standby') {
      connectRFB();
    } else if (!vncUrl || sessionId === 'standby') {
      setConnectionStatus('disconnected');
    }

    return () => {
      if (retryTimeoutRef.current) {
        clearTimeout(retryTimeoutRef.current);
      }
      if (rfbRef.current) {
        try {
          rfbRef.current.disconnect();
        } catch {
          // ignore
        }
        rfbRef.current = null;
      }
    };
  }, [vncUrl, sessionId, connectRFB]);

  // Handle Fullscreen Toggle
  const toggleFullscreen = () => {
    if (!containerRef.current) return;
    if (!document.fullscreenElement) {
      containerRef.current.requestFullscreen().then(() => setIsFullscreen(true)).catch(() => {});
    } else {
      document.exitFullscreen().then(() => setIsFullscreen(false)).catch(() => {});
    }
  };

  // Keyboard shortcut injectors into real RFB session
  const sendKeyCombo = (keysym: number, code: string) => {
    if (rfbRef.current && connectionStatus === 'connected') {
      rfbRef.current.sendKey(keysym, code);
    }
  };

  const sendCtrlC = () => {
    if (rfbRef.current && connectionStatus === 'connected') {
      // Key down Ctrl, key down C, key up C, key up Ctrl
      rfbRef.current.sendKey(0xffe3, 'ControlLeft', true);
      rfbRef.current.sendKey(0x0063, 'KeyC', true);
      rfbRef.current.sendKey(0x0063, 'KeyC', false);
      rfbRef.current.sendKey(0xffe3, 'ControlLeft', false);
    }
  };

  const handleCtrlAltDel = () => {
    if (rfbRef.current && connectionStatus === 'connected') {
      rfbRef.current.sendCtrlAltDel();
    }
  };

  // Capture real HTML5 Canvas screenshot
  const handleCaptureScreenshot = () => {
    const canvas = containerRef.current?.querySelector('canvas');
    if (canvas) {
      if (onScreenshotTriggered) {
        onScreenshotTriggered(canvas);
      }
      const link = document.createElement('a');
      link.download = `malvim_vnc_${Date.now()}.png`;
      link.href = canvas.toDataURL('image/png');
      link.click();
      setScreenshotSuccess(true);
      setTimeout(() => setScreenshotSuccess(false), 2000);
    }
  };

  const toggleScaleMode = () => {
    const nextMode = scaleMode === 'fit' ? 'native' : 'fit';
    setScaleMode(nextMode);
    if (rfbRef.current) {
      rfbRef.current.scaleViewport = nextMode === 'fit';
    }
  };

  return (
    <div className="flex flex-col h-full overflow-hidden bg-[#0F172A] border border-slate-800/80 rounded-xl shadow-xl">
      {/* Deck Header */}
      <div className="py-2 px-3 border-b border-slate-800 flex items-center justify-between bg-[#080C14]/90">
        <div className="flex items-center gap-2">
          <div className="p-1 rounded bg-indigo-500/10 text-indigo-400">
            <Monitor className="h-4 w-4" />
          </div>
          <div className="flex items-center gap-2">
            <span className="font-semibold text-xs tracking-tight text-primary">
              GUEST DESKTOP VIEWPORT
            </span>
            <span className="text-[10px] px-1.5 py-0.5 rounded font-mono bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
              Real noVNC RFB
            </span>
          </div>
        </div>

        {/* Viewport Meta & Status */}
        <div className="flex items-center gap-3 text-xs font-mono">
          <div className="flex items-center gap-1.5 text-faint">
            <span
              className={`w-2 h-2 rounded-full ${
                timeTravelTime !== null
                  ? 'bg-purple-400 animate-pulse'
                  : connectionStatus === 'connected'
                  ? 'bg-emerald-400 shadow-sm shadow-emerald-400/50'
                  : connectionStatus === 'connecting'
                  ? 'bg-amber-400 animate-pulse'
                  : 'bg-slate-600'
              }`}
            />
            <span className="text-[11px] text-muted">
              {timeTravelTime !== null
                ? 'TIMETRAVEL'
                : connectionStatus === 'connected'
                ? 'RFB LIVE'
                : connectionStatus === 'connecting'
                ? 'CONNECTING'
                : 'STANDBY'}
            </span>
          </div>
          {connectionStatus === 'connected' && (
            <div className="hidden sm:flex items-center gap-1 text-[11px] text-faint">
              <span className="text-cyan-400 font-bold">{vncUrl.replace('ws://', '')}</span>
            </div>
          )}
        </div>
      </div>

      {/* Main Canvas Viewport Area */}
      <div
        className="relative flex-1 bg-black overflow-hidden flex items-center justify-center cursor-default select-none"
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        onClick={() => {
          if (rfbRef.current && connectionStatus === 'connected') {
            rfbRef.current.focus();
          }
        }}
      >
        {/* Drag & Drop Injection Overlay */}
        {isDragging && (
          <div className="absolute inset-0 z-40 bg-indigo-950/85 backdrop-blur-sm border-2 border-dashed border-indigo-400 flex flex-col items-center justify-center gap-3 animate-in fade-in duration-150 pointer-events-none">
            <div className="p-4 rounded-2xl bg-indigo-500/20 border border-indigo-400/40 text-indigo-300 animate-bounce">
              <UploadCloud className="h-10 w-10" />
            </div>
            <div className="text-center font-mono">
              <div className="text-base font-bold text-slate-100">Drop to Inject File</div>
              <div className="text-xs text-indigo-300 mt-1">Destination: /tmp/&lt;filename&gt; (chmod 0755)</div>
            </div>
          </div>
        )}

        {/* Temporary Injection Toast */}
        {toastMessage && (
          <div className="absolute top-4 left-1/2 -translate-x-1/2 z-50 flex items-center gap-2 px-3.5 py-2 rounded-xl bg-slate-900/95 border border-indigo-500/50 shadow-2xl text-xs font-mono text-indigo-300 animate-in fade-in slide-in-from-top-2 duration-200">
            <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
            <span>{toastMessage}</span>
          </div>
        )}

        {/* Real noVNC mount container */}
        <div
          ref={containerRef}
          className="w-full h-full flex items-center justify-center [&>canvas]:max-w-full [&>canvas]:max-h-full [&>canvas]:object-contain"
        />

        {/* Time-Travel Keyframe Replay Overlay */}
        {timeTravelTime !== null && activeKeyframe && (
          <div className="absolute inset-0 z-30 flex items-center justify-center bg-black/95 overflow-hidden">
            {/* Keyframe Visual */}
            {activeKeyframe.data_uri || activeKeyframe.data_url ? (
              <img
                src={activeKeyframe.data_uri || activeKeyframe.data_url}
                alt={activeKeyframe.label || 'Historical Keyframe'}
                className="w-full h-full object-contain pointer-events-none select-none"
              />
            ) : (
              <div className="text-slate-400 font-mono text-xs flex flex-col items-center gap-2">
                <Camera className="h-8 w-8 text-indigo-400 animate-pulse" />
                <span>Captured Frame at T+{activeKeyframe.relative_sec.toFixed(1)}s</span>
              </div>
            )}

            {/* Top Watermark & Return-to-Live Pill */}
            <div className="absolute top-3 left-3 right-3 flex items-center justify-between pointer-events-auto">
              <div className="flex items-center gap-2 px-3 py-1.5 rounded-xl bg-slate-950/90 backdrop-blur-md border border-purple-500/50 text-purple-200 text-xs font-mono shadow-2xl">
                <Camera className="h-3.5 w-3.5 text-purple-400 animate-pulse" />
                <span className="font-bold text-white tracking-wide">KEYFRAME REPLAY</span>
                <span className="text-slate-600">|</span>
                <span className="text-cyan-300 font-bold">T+{activeKeyframe.relative_sec.toFixed(1)}s</span>
                {activeKeyframe.label && (
                  <span className="hidden sm:inline text-slate-400 font-normal">({activeKeyframe.label})</span>
                )}
              </div>

              {onReturnToLive && (
                <button
                  onClick={onReturnToLive}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-mono font-bold shadow-xl transition-all"
                  title="Resume live RFB console"
                >
                  <Wifi className="h-3.5 w-3.5" />
                  <span>Resume Live View</span>
                </button>
              )}
            </div>

            {/* Bottom Scrub Position Watermark */}
            <div className="absolute bottom-3 right-3 px-2.5 py-1 rounded-lg bg-black/80 backdrop-blur-md border border-slate-800 text-[11px] font-mono text-slate-400">
              Scrub Position: <span className="text-cyan-400 font-bold">T+{timeTravelTime.toFixed(1)}s</span>
            </div>
          </div>
        )}

        {/* State: Disconnected / Standby */}
        {connectionStatus === 'disconnected' && (
          <div className="absolute inset-0 flex flex-col items-center justify-center bg-slate-950/95 text-center p-6 z-10 font-mono">
            <div className="p-4 rounded-2xl bg-surface/80 border border-subtle mb-4 text-slate-500 shadow-2xl">
              <Monitor className="h-10 w-10 text-indigo-400/70" />
            </div>
            <div className="text-sm font-semibold text-slate-200 mb-1.5">
              Hypervisor Standby. Upload a sample to detonate.
            </div>
            <p className="text-xs text-muted max-w-md leading-relaxed mb-4">
              Micro-VM guest is offline. Click <strong className="text-indigo-300">Detonate</strong> in the top navigation bar to upload an ELF/PE binary and spin up an isolated QEMU KVM instance with live RFB telemetry.
            </p>
            {vncUrl && (
              <button
                onClick={() => connectRFB()}
                className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-mono font-medium transition-colors shadow-lg shadow-indigo-600/30"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                <span>Connect to {vncUrl}</span>
              </button>
            )}
            {errorMessage && (
              <div className="mt-3 flex items-center gap-1.5 text-xs text-amber-400/90 font-mono">
                <AlertCircle className="h-3.5 w-3.5" />
                <span>{errorMessage}</span>
              </div>
            )}
          </div>
        )}

        {/* State: Connecting / Booting */}
        {connectionStatus === 'connecting' && (
          <div className="absolute inset-0 flex flex-col items-center justify-center bg-slate-950/90 text-center p-6 z-10 font-mono">
            <div className="inline-block animate-spin rounded-full h-9 w-9 border-t-2 border-b-2 border-cyan-400 mb-4" />
            <div className="text-xs text-cyan-300 font-mono font-semibold">
              [i] QEMU KVM initializing... Connecting to VNC {vncUrl}...
            </div>
            <div className="text-[11px] text-faint mt-1.5">
              {retryAttempt > 0
                ? `Awaiting framebuffer listener (attempt ${retryAttempt}/6)...`
                : 'Establishing VirtIO RFB framebuffer pipe...'}
            </div>
          </div>
        )}

        {/* Overlays on active connection */}
        {connectionStatus === 'connected' && (
          <>
            {/* Air-gap Badge */}
            <div className="absolute bottom-3 left-3 bg-slate-950/85 backdrop-blur-md px-3 py-1.5 rounded-xl border border-slate-800 text-[11px] font-mono text-slate-300 shadow-xl flex items-center gap-2.5 z-20">
              <div className="flex items-center gap-1 text-cyan-400">
                <Wifi className="h-3.5 w-3.5" />
                <span>192.168.100.15 (Restricted)</span>
              </div>
              <span className="w-px h-3 bg-slate-800" />
              <button
                onClick={onExtendTime}
                className="text-indigo-400 hover:text-indigo-300 flex items-center gap-1 font-semibold"
                title="Add 60 seconds to detonation timeout"
              >
                <PlusCircle className="h-3 w-3" />
                <span>+60s</span>
              </button>
            </div>
          </>
        )}
      </div>

      {/* Viewport Control Bar */}
      <div className="px-3 py-2 bg-surface/80 border-t border-subtle flex flex-wrap items-center justify-between gap-2 text-xs">
        {/* Left: Virtual Key Injectors */}
        <div className="flex items-center gap-1.5">
          <span className="text-[10px] font-mono text-faint uppercase mr-1 flex items-center gap-1">
            <Keyboard className="h-3 w-3" /> Keys:
          </span>
          <button
            onClick={handleCtrlAltDel}
            disabled={connectionStatus !== 'connected'}
            className="px-2 py-1 rounded bg-inset hover:bg-elevated disabled:opacity-40 disabled:pointer-events-none border border-subtle text-slate-300 hover:text-white font-mono text-[11px] transition-colors"
            title="Inject Ctrl+Alt+Del into Guest Desktop"
          >
            Ctrl+Alt+Del
          </button>
          <button
            onClick={sendCtrlC}
            disabled={connectionStatus !== 'connected'}
            className="px-2 py-1 rounded bg-inset hover:bg-elevated disabled:opacity-40 disabled:pointer-events-none border border-subtle text-slate-300 hover:text-white font-mono text-[11px] transition-colors"
            title="Inject Ctrl+C (Interrupt)"
          >
            Ctrl+C
          </button>
          <button
            onClick={() => sendKeyCombo(0xff1b, 'Escape')}
            disabled={connectionStatus !== 'connected'}
            className="px-2 py-1 rounded bg-inset hover:bg-elevated disabled:opacity-40 disabled:pointer-events-none border border-subtle text-slate-300 hover:text-white font-mono text-[11px] transition-colors"
            title="Inject Escape key"
          >
            Esc
          </button>
          <button
            onClick={() => sendKeyCombo(0xff09, 'Tab')}
            disabled={connectionStatus !== 'connected'}
            className="px-2 py-1 rounded bg-inset hover:bg-elevated disabled:opacity-40 disabled:pointer-events-none border border-subtle text-slate-300 hover:text-white font-mono text-[11px] transition-colors"
            title="Inject Tab key"
          >
            Tab
          </button>
          <button
            onClick={() => sendKeyCombo(0xffeb, 'MetaLeft')}
            disabled={connectionStatus !== 'connected'}
            className="px-2 py-1 rounded bg-inset hover:bg-elevated disabled:opacity-40 disabled:pointer-events-none border border-subtle text-slate-300 hover:text-white font-mono text-[11px] transition-colors"
            title="Inject Super / Windows key"
          >
            Super
          </button>

          <span className="w-px h-3 bg-slate-800" />

          {/* Auxiliary File Injector */}
          <input
            type="file"
            ref={fileInputRef}
            onChange={handleFileInputChange}
            className="hidden"
          />
          <button
            onClick={() => fileInputRef.current?.click()}
            disabled={isInjecting}
            className="px-2 py-1 rounded bg-indigo-600/20 hover:bg-indigo-600/30 active:bg-indigo-600/40 border border-indigo-500/30 text-indigo-300 hover:text-indigo-200 font-mono text-[11px] font-semibold transition-colors flex items-center gap-1"
            title="Inject local file directly into guest /tmp/ over VirtIO serial"
          >
            <FileUp className="h-3 w-3 text-indigo-400" />
            <span>{isInjecting ? 'Injecting...' : 'Inject File'}</span>
          </button>
        </div>

        {/* Right: Viewport Display Controls */}
        <div className="flex items-center gap-1.5">
          <button
            onClick={toggleScaleMode}
            className="px-2 py-1 rounded bg-inset hover:bg-elevated border border-subtle text-slate-300 hover:text-white font-mono text-[11px] transition-colors flex items-center gap-1"
            title="Toggle Scale to Fit vs Native 1:1 Pixel Aspect"
          >
            <Layers className="h-3 w-3" />
            <span>{scaleMode === 'fit' ? 'Fit' : '1:1'}</span>
          </button>

          <button
            onClick={handleCaptureScreenshot}
            disabled={connectionStatus !== 'connected'}
            className="p-1.5 rounded bg-inset hover:bg-elevated disabled:opacity-40 disabled:pointer-events-none border border-subtle text-slate-400 hover:text-white transition-colors"
            title="Capture Screenshot from Guest Canvas"
          >
            {screenshotSuccess ? (
              <Check className="h-3.5 w-3.5 text-emerald-400" />
            ) : (
              <Camera className="h-3.5 w-3.5" />
            )}
          </button>

          <button
            onClick={() => connectRFB()}
            className="p-1.5 rounded bg-inset hover:bg-elevated border border-subtle text-slate-400 hover:text-white transition-colors"
            title="Reconnect RFB Stream"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>

          <button
            onClick={toggleFullscreen}
            className="p-1.5 rounded bg-inset hover:bg-elevated border border-subtle text-slate-400 hover:text-white transition-colors"
            title="Toggle Fullscreen"
          >
            {isFullscreen ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
          </button>
        </div>
      </div>
    </div>
  );
};
