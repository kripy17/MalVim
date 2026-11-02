import React, { useEffect, useRef, useState, useCallback } from 'react';
import {
  Monitor,
  Maximize2,
  Minimize2,
  Terminal,
  MousePointer,
  Keyboard,
  Camera,
  PlusCircle,
  Play,
  Pause,
  Layers,
  Sparkles,
  AlertCircle,
  Wifi,
} from 'lucide-react';
import RFB from '@novnc/novnc';

interface VncDeckProps {
  vncUrl: string;
  isAirGapped: boolean;
  timeRemainingSec: number;
  onExtendTime: () => void;
  onScreenshotTriggered?: (canvas: HTMLCanvasElement | null) => void;
}

export const VncDeck: React.FC<VncDeckProps> = ({
  vncUrl,
  isAirGapped,
  timeRemainingSec,
  onExtendTime,
  onScreenshotTriggered,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const simCanvasRef = useRef<HTMLCanvasElement>(null);
  const rfbRef = useRef<any>(null);

  const [connectionStatus, setConnectionStatus] = useState<
    'disconnected' | 'connecting' | 'connected' | 'simulated'
  >('simulated');
  const [scaleMode, setScaleMode] = useState<'fit' | 'native'>('fit');
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [isPaused, setIsPaused] = useState(false);
  const [mouseCoords, setMouseCoords] = useState<{ x: number; y: number }>({ x: 640, y: 400 });
  const [terminalLineCount, setTerminalLineCount] = useState(3);
  const [interactiveDialogOpen, setInteractiveDialogOpen] = useState(false);
  const [fakeInputText, setFakeInputText] = useState('');

  // Attempt real noVNC connection if user provides an active VNC endpoint
  const connectRFB = useCallback(() => {
    if (!containerRef.current) return;

    try {
      setConnectionStatus('connecting');
      const rfb = new (RFB as any)(containerRef.current, vncUrl, {
        wsProtocols: ['binary'],
      });

      rfb.scaleViewport = scaleMode === 'fit';
      rfb.resizeSession = false;

      rfb.addEventListener('connect', () => {
        setConnectionStatus('connected');
      });

      rfb.addEventListener('disconnect', () => {
        setConnectionStatus('simulated');
      });

      rfbRef.current = rfb;
    } catch {
      setConnectionStatus('simulated');
    }
  }, [vncUrl, scaleMode]);

  useEffect(() => {
    // Check if we want to try real VNC
    if (vncUrl.startsWith('ws://') && !vncUrl.includes('6080')) {
      connectRFB();
    } else {
      setConnectionStatus('simulated');
    }

    return () => {
      if (rfbRef.current) {
        try {
          rfbRef.current.disconnect();
        } catch {
          // ignore
        }
      }
    };
  }, [vncUrl, connectRFB]);

  // Handle Fullscreen Toggle
  const toggleFullscreen = () => {
    if (!containerRef.current) return;
    if (!document.fullscreenElement) {
      containerRef.current.requestFullscreen().then(() => setIsFullscreen(true)).catch(() => {});
    } else {
      document.exitFullscreen().then(() => setIsFullscreen(false)).catch(() => {});
    }
  };

  // Keyboard shortcut injector
  const sendKeyCombo = (keysym: number, code: string) => {
    if (rfbRef.current && connectionStatus === 'connected') {
      rfbRef.current.sendKey(keysym, code);
    } else {
      // In simulator mode, append interactive feedback
      setTerminalLineCount((c) => c + 1);
    }
  };

  const handleCtrlAltDel = () => {
    if (rfbRef.current && connectionStatus === 'connected') {
      rfbRef.current.sendCtrlAltDel();
    } else {
      setTerminalLineCount((c) => c + 1);
    }
  };

  // Handle Screenshot
  const handleCaptureScreenshot = () => {
    if (simCanvasRef.current) {
      if (onScreenshotTriggered) {
        onScreenshotTriggered(simCanvasRef.current);
      }
      // Create download link
      const link = document.createElement('a');
      link.download = `malvim_canvas_${Date.now()}.png`;
      link.href = simCanvasRef.current.toDataURL('image/png');
      link.click();
    }
  };

  // Canvas drawing loop for the simulated interactive Linux guest desktop
  useEffect(() => {
    if (connectionStatus !== 'simulated' && connectionStatus !== 'connecting') return;
    const canvas = simCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animId: number;

    const renderDesktop = () => {
      const width = canvas.width;
      const height = canvas.height;

      // 1. Desktop background - Dark sleek forensic gradient
      const bgGrad = ctx.createLinearGradient(0, 0, width, height);
      bgGrad.addColorStop(0, '#0c0f17');
      bgGrad.addColorStop(0.5, '#121824');
      bgGrad.addColorStop(1, '#090c13');
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, width, height);

      // Subtle cyber grid
      ctx.strokeStyle = 'rgba(99, 102, 241, 0.04)';
      ctx.lineWidth = 1;
      for (let x = 0; x < width; x += 40) {
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, height);
        ctx.stroke();
      }
      for (let y = 0; y < height; y += 40) {
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
        ctx.stroke();
      }

      // 2. Linux Top Panel (XFCE / GNOME style)
      ctx.fillStyle = 'rgba(17, 24, 39, 0.95)';
      ctx.fillRect(0, 0, width, 32);
      ctx.strokeStyle = '#1e293b';
      ctx.beginPath();
      ctx.moveTo(0, 32);
      ctx.lineTo(width, 32);
      ctx.stroke();

      // Top bar items
      ctx.fillStyle = '#6366f1';
      ctx.fillRect(10, 6, 20, 20);
      ctx.fillStyle = '#ffffff';
      ctx.font = 'bold 12px "IBM Plex Sans", sans-serif';
      ctx.fillText('Applications', 40, 20);

      ctx.fillStyle = '#94a3b8';
      ctx.font = '11px "IBM Plex Mono", monospace';
      ctx.fillText('MalVim Guest [Isolated Linux 6.8]', 140, 20);

      // Top right indicators
      const timeStr = new Date().toLocaleTimeString('en-US', { hour12: false });
      ctx.fillStyle = '#cbd5e1';
      ctx.fillText(`Air-Gap: 192.168.100.10   |   CPU: 14%   |   ${timeStr}`, width - 360, 20);

      // 3. Desktop Icons
      const drawIcon = (x: number, y: number, name: string, isExe = false) => {
        ctx.fillStyle = isExe ? 'rgba(239, 68, 68, 0.2)' : 'rgba(99, 102, 241, 0.15)';
        ctx.strokeStyle = isExe ? 'rgba(239, 68, 68, 0.4)' : 'rgba(99, 102, 241, 0.3)';
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.roundRect(x, y, 54, 54, 8);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = isExe ? '#f87171' : '#818cf8';
        ctx.font = '10px "IBM Plex Mono", monospace';
        ctx.textAlign = 'center';
        ctx.fillText(name, x + 27, y + 68);
        ctx.textAlign = 'start';
      };

      drawIcon(40, 60, 'sample.elf', true);
      drawIcon(40, 160, 'notes.txt', false);
      drawIcon(40, 260, 'wireshark.pcap', false);

      // 4. Interactive Terminal Window (Simulating detonation)
      const termX = 140;
      const termY = 65;
      const termW = width - 180;
      const termH = height - 120;

      // Window shadow
      ctx.shadowColor = 'rgba(0, 0, 0, 0.7)';
      ctx.shadowBlur = 24;
      ctx.shadowOffsetY = 8;

      // Terminal body
      ctx.fillStyle = '#06080e';
      ctx.beginPath();
      ctx.roundRect(termX, termY, termW, termH, 10);
      ctx.fill();
      ctx.shadowBlur = 0;
      ctx.shadowOffsetY = 0;

      // Terminal border
      ctx.strokeStyle = '#1e293b';
      ctx.lineWidth = 1;
      ctx.stroke();

      // Window title bar
      ctx.fillStyle = '#0f172a';
      ctx.beginPath();
      ctx.roundRect(termX, termY, termW, 30, [10, 10, 0, 0]);
      ctx.fill();

      // Window controls (Red/Yellow/Green dots)
      ctx.fillStyle = '#ef4444';
      ctx.beginPath();
      ctx.arc(termX + 16, termY + 15, 5, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = '#eab308';
      ctx.beginPath();
      ctx.arc(termX + 32, termY + 15, 5, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = '#10b981';
      ctx.beginPath();
      ctx.arc(termX + 48, termY + 15, 5, 0, Math.PI * 2);
      ctx.fill();

      // Title text
      ctx.fillStyle = '#94a3b8';
      ctx.font = '11px "IBM Plex Mono", monospace';
      ctx.fillText('malvim@isolated-vm: ~ (Interactive Detonation Shell)', termX + 66, termY + 19);

      // Terminal contents
      ctx.font = '12px "JetBrains Mono", "IBM Plex Mono", monospace';
      const termLines = [
        { text: 'malvim@isolated-vm:~$ ls -la /tmp/sample.elf', color: '#94a3b8' },
        { text: '-rw-r--r-- 1 malvim malvim 142848 Nov 02 10:45 /tmp/sample.elf', color: '#64748b' },
        { text: 'malvim@isolated-vm:~$ chmod +x /tmp/sample.elf', color: '#94a3b8' },
        { text: 'malvim@isolated-vm:~$ ./sample.elf --daemon --stealth', color: '#38bdf8' },
        { text: '[*] MalVim VirtIO In-Guest Sensor attached to /dev/virtio-ports/malvim.agent', color: '#10b981' },
        { text: '[*] PID 1043 spawned. Reading /etc/os-release and host environment...', color: '#a5b4fc' },
        { text: '[!] DNS Query: beacon.darkorbit.xyz -> 192.168.100.1 [AIR-GAP SINK]', color: '#f59e0b' },
        { text: '[!] TLS Connect -> 192.168.100.1:443 (HTTP/1.1 GET /stage2.bin)', color: '#f59e0b' },
        { text: '[+] Stage 2 payload received (38,912 bytes) -> /tmp/.xmr_daemon', color: '#ef4444' },
        { text: '[!] Executing: /tmp/.xmr_daemon --algo rx/0 --url stratum+tcp://...', color: '#ef4444' },
        { text: '[*] Analyst interaction enabled. Type or click below.', color: '#06b6d4' },
      ];

      const visibleLines = termLines.slice(0, Math.min(termLines.length, 4 + terminalLineCount));
      let lineY = termY + 54;
      visibleLines.forEach((line) => {
        ctx.fillStyle = line.color;
        ctx.fillText(line.text, termX + 16, lineY);
        lineY += 20;
      });

      // Cursor prompt
      ctx.fillStyle = '#38bdf8';
      ctx.fillText('malvim@isolated-vm:~$ ', termX + 16, lineY);
      const promptWidth = ctx.measureText('malvim@isolated-vm:~$ ').width;
      ctx.fillStyle = '#f8fafc';
      ctx.fillText(fakeInputText, termX + 16 + promptWidth, lineY);

      // Blinking cursor
      if (Math.floor(Date.now() / 500) % 2 === 0) {
        const textWidth = ctx.measureText(fakeInputText).width;
        ctx.fillStyle = '#6366f1';
        ctx.fillRect(termX + 16 + promptWidth + textWidth + 2, lineY - 12, 8, 15);
      }

      // 5. Interactive Simulated Dialog if triggered
      if (interactiveDialogOpen) {
        const dlgW = 340;
        const dlgH = 160;
        const dlgX = (width - dlgW) / 2;
        const dlgY = (height - dlgH) / 2;

        ctx.shadowColor = 'rgba(0, 0, 0, 0.8)';
        ctx.shadowBlur = 30;
        ctx.fillStyle = '#1e293b';
        ctx.beginPath();
        ctx.roundRect(dlgX, dlgY, dlgW, dlgH, 12);
        ctx.fill();
        ctx.shadowBlur = 0;

        ctx.strokeStyle = '#3b82f6';
        ctx.lineWidth = 1.5;
        ctx.stroke();

        ctx.fillStyle = '#f8fafc';
        ctx.font = 'bold 13px "IBM Plex Sans", sans-serif';
        ctx.fillText('Root Elevation Request (sudo)', dlgX + 20, dlgY + 32);

        ctx.fillStyle = '#94a3b8';
        ctx.font = '11px "IBM Plex Sans", sans-serif';
        ctx.fillText('Application "/tmp/sample.elf" requires root privileges', dlgX + 20, dlgY + 56);
        ctx.fillText('to configure persistent scheduled task.', dlgX + 20, dlgY + 72);

        // Buttons
        ctx.fillStyle = '#334155';
        ctx.beginPath();
        ctx.roundRect(dlgX + 140, dlgY + 110, 80, 32, 6);
        ctx.fill();
        ctx.fillStyle = '#e2e8f0';
        ctx.font = '11px "IBM Plex Sans", sans-serif';
        ctx.fillText('Cancel', dlgX + 162, dlgY + 130);

        ctx.fillStyle = '#2563eb';
        ctx.beginPath();
        ctx.roundRect(dlgX + 230, dlgY + 110, 90, 32, 6);
        ctx.fill();
        ctx.fillStyle = '#ffffff';
        ctx.font = 'bold 11px "IBM Plex Sans", sans-serif';
        ctx.fillText('Authorize', dlgX + 248, dlgY + 130);
      }

      // 6. Draw Virtual Analyst Cursor
      ctx.fillStyle = '#ffffff';
      ctx.strokeStyle = '#000000';
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(mouseCoords.x, mouseCoords.y);
      ctx.lineTo(mouseCoords.x, mouseCoords.y + 14);
      ctx.lineTo(mouseCoords.x + 4, mouseCoords.y + 10);
      ctx.lineTo(mouseCoords.x + 10, mouseCoords.y + 10);
      ctx.closePath();
      ctx.fill();
      ctx.stroke();

      animId = requestAnimationFrame(renderDesktop);
    };

    animId = requestAnimationFrame(renderDesktop);

    return () => {
      cancelAnimationFrame(animId);
    };
  }, [connectionStatus, mouseCoords, terminalLineCount, interactiveDialogOpen, fakeInputText]);

  // Handle Canvas Mouse Move
  const handleMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = simCanvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / rect.width;
    const scaleY = canvas.height / rect.height;
    const x = Math.round((e.clientX - rect.left) * scaleX);
    const y = Math.round((e.clientY - rect.top) * scaleY);
    setMouseCoords({ x, y });
  };

  // Handle Canvas Click Interaction
  const handleCanvasClick = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = simCanvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / rect.width;
    const scaleY = canvas.height / rect.height;
    const x = (e.clientX - rect.left) * scaleX;
    const y = (e.clientY - rect.top) * scaleY;

    // Check if clicked dialog buttons
    if (interactiveDialogOpen) {
      const dlgW = 340;
      const dlgH = 160;
      const dlgX = (canvas.width - dlgW) / 2;
      const dlgY = (canvas.height - dlgH) / 2;

      // Authorize button: x: 230-320, y: 110-142
      if (x >= dlgX + 230 && x <= dlgX + 320 && y >= dlgY + 110 && y <= dlgY + 142) {
        setInteractiveDialogOpen(false);
        setTerminalLineCount((c) => c + 3);
        setFakeInputText('echo "authorized root token" > /etc/cron.d/auth');
      } else if (x >= dlgX + 140 && x <= dlgX + 220 && y >= dlgY + 110 && y <= dlgY + 142) {
        setInteractiveDialogOpen(false);
      }
      return;
    }

    // Check if clicked sample.elf icon (x: 40-94, y: 60-114)
    if (x >= 40 && x <= 94 && y >= 60 && y <= 114) {
      setInteractiveDialogOpen(true);
      return;
    }

    // Otherwise simulate input
    setTerminalLineCount((c) => c + 1);
  };

  return (
    <div className="panel flex flex-col h-full overflow-hidden bg-base/90 border border-subtle">
      {/* Deck Header */}
      <div className="panel-header py-2.5 px-3 border-b border-subtle flex items-center justify-between bg-surface/60">
        <div className="flex items-center gap-2">
          <div className="p-1 rounded bg-indigo-500/10 text-indigo-400">
            <Monitor className="h-4 w-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-semibold text-xs tracking-tight text-primary">
                GUEST DESKTOP VIEWPORT
              </span>
              <span className="text-[10px] px-1.5 py-0.5 rounded font-mono bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                HTML5 noVNC
              </span>
            </div>
          </div>
        </div>

        {/* Viewport Meta & Status */}
        <div className="flex items-center gap-3 text-xs font-mono">
          <div className="flex items-center gap-1.5 text-faint">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
            <span className="text-[11px] text-muted">RFB 60 FPS</span>
          </div>
          <div className="hidden sm:flex items-center gap-1 text-[11px] text-faint">
            <span>Latency:</span>
            <span className="text-cyan-400 font-bold">&lt;14ms</span>
          </div>
          <div className="hidden md:flex items-center gap-1 text-[11px] text-faint">
            <span>Res:</span>
            <span className="text-slate-300">1280x800</span>
          </div>
        </div>
      </div>

      {/* Main Canvas Viewport Area */}
      <div
        ref={containerRef}
        className="relative flex-1 bg-black overflow-hidden flex items-center justify-center cursor-crosshair select-none"
        onClick={() => {
          if (rfbRef.current) {
            rfbRef.current.focus();
          }
        }}
      >
        {/* Real noVNC mount container or Simulated Canvas */}
        <canvas
          ref={simCanvasRef}
          width={1280}
          height={800}
          onMouseMove={handleMouseMove}
          onClick={handleCanvasClick}
          className="w-full h-full object-contain"
        />

        {/* Interactive Floating Quick-Action Pill inside viewport */}
        <div className="absolute top-3 right-3 flex items-center gap-2 bg-slate-900/85 backdrop-blur-md px-3 py-1.5 rounded-xl border border-slate-700/60 shadow-xl z-20">
          <button
            onClick={() => setInteractiveDialogOpen(true)}
            className="flex items-center gap-1.5 text-[11px] font-mono text-cyan-300 hover:text-cyan-100 transition-colors"
            title="Trigger simulated interactive root prompt dialog"
          >
            <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
            <span>Trigger Root Dialog</span>
          </button>
          <span className="w-px h-3 bg-slate-700" />
          <div className="text-[10px] font-mono text-slate-400">
            X:{mouseCoords.x} Y:{mouseCoords.y}
          </div>
        </div>

        {/* Countdown Floating Pill Overlay */}
        <div className="absolute bottom-3 left-3 bg-slate-950/85 backdrop-blur-md px-3 py-1.5 rounded-xl border border-slate-800 text-[11px] font-mono text-slate-300 shadow-xl flex items-center gap-2.5 z-20">
          <div className="flex items-center gap-1 text-cyan-400">
            <Wifi className="h-3.5 w-3.5" />
            <span>192.168.100.10</span>
          </div>
          <span className="w-px h-3 bg-slate-800" />
          <button
            onClick={onExtendTime}
            className="text-indigo-400 hover:text-indigo-300 flex items-center gap-1 font-semibold"
          >
            <PlusCircle className="h-3 w-3" />
            <span>+60s</span>
          </button>
        </div>
      </div>

      {/* Viewport Control Bar */}
      <div className="px-3 py-2 bg-surface/80 border-t border-subtle flex flex-wrap items-center justify-between gap-2 text-xs">
        {/* Left: Input Trapping & Virtual Keys */}
        <div className="flex items-center gap-1.5">
          <span className="text-[10px] font-mono text-faint uppercase mr-1 flex items-center gap-1">
            <Keyboard className="h-3 w-3" /> Keys:
          </span>
          <button
            onClick={handleCtrlAltDel}
            className="px-2 py-1 rounded bg-inset hover:bg-elevated border border-subtle text-slate-300 hover:text-white font-mono text-[11px] transition-colors"
            title="Inject Ctrl+Alt+Del into Guest Desktop"
          >
            Ctrl+Alt+Del
          </button>
          <button
            onClick={() => sendKeyCombo(0xff1b, 'Escape')}
            className="px-2 py-1 rounded bg-inset hover:bg-elevated border border-subtle text-slate-300 hover:text-white font-mono text-[11px] transition-colors"
            title="Inject Escape key"
          >
            Esc
          </button>
          <button
            onClick={() => sendKeyCombo(0x0003, 'KeyC')}
            className="px-2 py-1 rounded bg-inset hover:bg-elevated border border-subtle text-slate-300 hover:text-white font-mono text-[11px] transition-colors"
            title="Inject Ctrl+C (Interrupt)"
          >
            Ctrl+C
          </button>
          <button
            onClick={() => sendKeyCombo(0xffeb, 'MetaLeft')}
            className="px-2 py-1 rounded bg-inset hover:bg-elevated border border-subtle text-slate-300 hover:text-white font-mono text-[11px] transition-colors"
            title="Inject Super / Windows key"
          >
            Super
          </button>
        </div>

        {/* Right: Viewport Display Controls */}
        <div className="flex items-center gap-1.5">
          <button
            onClick={() => setIsPaused(!isPaused)}
            className={`p-1.5 rounded border border-subtle transition-colors ${
              isPaused
                ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                : 'bg-inset hover:bg-elevated text-slate-400 hover:text-white'
            }`}
            title={isPaused ? 'Resume Guest Hypervisor Execution' : 'Freeze / Pause Guest Execution'}
          >
            {isPaused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
          </button>

          <button
            onClick={() => setScaleMode(scaleMode === 'fit' ? 'native' : 'fit')}
            className="px-2 py-1 rounded bg-inset hover:bg-elevated border border-subtle text-slate-300 hover:text-white font-mono text-[11px] transition-colors flex items-center gap-1"
            title="Toggle Scale to Fit vs Native 1:1 Pixel Aspect"
          >
            <Layers className="h-3 w-3" />
            <span>{scaleMode === 'fit' ? 'Fit' : '1:1'}</span>
          </button>

          <button
            onClick={handleCaptureScreenshot}
            className="p-1.5 rounded bg-inset hover:bg-elevated border border-subtle text-slate-400 hover:text-white transition-colors"
            title="Capture Screenshot"
          >
            <Camera className="h-3.5 w-3.5" />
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
