import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import { AnalysisEvent, NetworkSinkEntry } from '../../types/telemetry';
import { useTelemetryContext } from '../../context/TelemetryContext';

export interface KeyframeEntry {
  index?: number;
  relative_sec: number;
  label?: string;
  data_uri?: string;
  data_url?: string;
  ocr_text?: string;
}

export interface PlaybackScrubberProps {
  currentTime: number; // in seconds
  totalDuration: number; // in seconds (e.g. 120)
  isLive: boolean;
  sessionMode?: 'standby' | 'replay' | 'live';
  onSeek: (time: number) => void;
  onToggleLive: () => void;
  events?: AnalysisEvent[];
  networkSinks?: NetworkSinkEntry[];
  keyframes?: KeyframeEntry[];
  searchQuery?: string;
  onExtendTime?: (seconds: number) => void;
  isManualStop?: boolean;
}

function formatMmSs(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(s / 60);
  const secs = s % 60;
  return `${mins < 10 ? '0' : ''}${mins}:${secs < 10 ? '0' : ''}${secs}`;
}

export const PlaybackScrubber: React.FC<PlaybackScrubberProps> = ({
  currentTime,
  totalDuration,
  isLive,
  sessionMode = 'live',
  onSeek,
  onToggleLive,
  events = [],
  networkSinks = [],
  keyframes = [],
  searchQuery = '',
  onExtendTime,
  isManualStop = false,
}) => {
  const { extendTime } = useTelemetryContext();
  const [isPlaying, setIsPlaying] = useState(false);
  const [showAddTime, setShowAddTime] = useState(false);

  const animFrameRef = useRef<number | null>(null);
  const lastTickTimeRef = useRef<number | null>(null);
  const trackRef = useRef<HTMLDivElement | null>(null);
  const duration = Math.max(1, totalDuration || 120);

  // Auto-pause if we switch back to live or if time exceeds duration
  useEffect(() => {
    if (isLive && isPlaying) {
      setIsPlaying(false);
    }
  }, [isLive, isPlaying]);

  // Animation frame loop for smooth playback
  useEffect(() => {
    if (!isPlaying) {
      if (animFrameRef.current !== null) {
        cancelAnimationFrame(animFrameRef.current);
        animFrameRef.current = null;
      }
      lastTickTimeRef.current = null;
      return;
    }

    const tick = (now: number) => {
      if (lastTickTimeRef.current !== null) {
        const deltaSec = (now - lastTickTimeRef.current) / 1000;
        const nextTime = currentTime + deltaSec;

        if (nextTime >= duration) {
          onSeek(duration);
          setIsPlaying(false);
          lastTickTimeRef.current = null;
          return;
        }

        onSeek(nextTime);
      }
      lastTickTimeRef.current = now;
      animFrameRef.current = requestAnimationFrame(tick);
    };

    animFrameRef.current = requestAnimationFrame(tick);

    return () => {
      if (animFrameRef.current !== null) {
        cancelAnimationFrame(animFrameRef.current);
      }
    };
  }, [isPlaying, currentTime, duration, onSeek]);

  const togglePlay = useCallback(() => {
    if (isPlaying) {
      setIsPlaying(false);
    } else {
      if (isLive) {
        onSeek(currentTime);
      }
      if (currentTime >= duration - 0.2) {
        onSeek(0);
      }
      setIsPlaying(true);
    }
  }, [isPlaying, isLive, currentTime, duration, onSeek]);

  // Spacebar hotkey to toggle Play/Pause
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.isContentEditable)
      ) {
        return;
      }

      if (e.code === 'Space') {
        e.preventDefault();
        togglePlay();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [togglePlay]);

  // Close add-time dropdown on outside click
  useEffect(() => {
    if (!showAddTime) return;
    const handleClickOutside = (e: MouseEvent) => {
      const target = e.target as HTMLElement;
      if (!target.closest('.vm-player-right')) {
        setShowAddTime(false);
      }
    };
    window.addEventListener('click', handleClickOutside);
    return () => window.removeEventListener('click', handleClickOutside);
  }, [showAddTime]);

  const progressPct = Math.min(100, Math.max(0, (currentTime / duration) * 100));
  const [isScrubbing, setIsScrubbing] = useState(false);

  const seekFromClientX = useCallback(
    (clientX: number) => {
      if (!trackRef.current) return;
      const rect = trackRef.current.getBoundingClientRect();
      const clickX = clientX - rect.left;
      const pct = Math.max(0, Math.min(1, clickX / rect.width));
      const targetTime = Math.round(pct * duration * 10) / 10;
      onSeek(targetTime);
    },
    [duration, onSeek]
  );

  const handleTrackMouseDown = (e: React.MouseEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsScrubbing(true);
    seekFromClientX(e.clientX);
  };

  useEffect(() => {
    if (!isScrubbing) return;

    const handleMouseMove = (e: MouseEvent) => {
      seekFromClientX(e.clientX);
    };

    const handleMouseUp = () => {
      setIsScrubbing(false);
    };

    window.addEventListener('mousemove', handleMouseMove);
    window.addEventListener('mouseup', handleMouseUp);
    return () => {
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('mouseup', handleMouseUp);
    };
  }, [isScrubbing, seekFromClientX]);

  const handleAddTime = (sec: number) => {
    if (onExtendTime) {
      onExtendTime(sec);
    } else {
      extendTime(sec);
    }
  };

  const toggleFullscreen = () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(() => {});
    } else {
      document.exitFullscreen().catch(() => {});
    }
  };

  const incidentDots = useMemo(() => {
    const list: Array<{ left: string; color: string; title: string; time: number; zIndex?: number }> = [];
    const seenBuckets = new Set<string>();

    // 1. Process activity (Blue markers: execve, fork)
    for (const ev of events || []) {
      if (ev.category === 'process' || ev.action === 'execve' || ev.action === 'fork') {
        const t = Math.round((ev.relative_sec || 0) * 10) / 10;
        const bucketKey = `proc_${Math.floor(t * 2)}`;
        if (!seenBuckets.has(bucketKey)) {
          seenBuckets.add(bucketKey);
          const pct = Math.min(99, Math.max(1, (t / duration) * 100));
          list.push({
            left: `${pct.toFixed(1)}%`,
            color: 'blue',
            title: `[PROCESS] ${ev.action}: ${ev.actor?.exe || ev.target?.path || 'process'} (T+${t.toFixed(1)}s)`,
            time: t,
            zIndex: 12,
          });
        }
      }
    }

    // 2. Network activity (Cyan markers: DNS, HTTP, TCP)
    for (const sink of networkSinks || []) {
      const t = Math.round((sink.relative_sec || 0) * 10) / 10;
      const bucketKey = `net_${Math.floor(t * 2)}`;
      if (!seenBuckets.has(bucketKey)) {
        seenBuckets.add(bucketKey);
        const pct = Math.min(99, Math.max(1, (t / duration) * 100));
        list.push({
          left: `${pct.toFixed(1)}%`,
          color: 'cyan',
          title: `[NETWORK] ${(sink.type || 'tcp').toUpperCase()}: ${sink.request} (T+${t.toFixed(1)}s)`,
          time: t,
          zIndex: 11,
        });
      }
    }

    // 3. File writes and registry modifications (Amber markers)
    for (const ev of events || []) {
      if (
        ev.category === 'file' ||
        ev.category === 'registry' ||
        ev.action === 'write' ||
        ev.action === 'create' ||
        ev.action === 'setvalue'
      ) {
        const t = Math.round((ev.relative_sec || 0) * 10) / 10;
        const bucketKey = `file_${Math.floor(t * 2)}`;
        if (!seenBuckets.has(bucketKey)) {
          seenBuckets.add(bucketKey);
          const pct = Math.min(99, Math.max(1, (t / duration) * 100));
          list.push({
            left: `${pct.toFixed(1)}%`,
            color: 'amber',
            title: `[${ev.category.toUpperCase()}] ${ev.action}: ${ev.target?.path || 'target'} (T+${t.toFixed(1)}s)`,
            time: t,
            zIndex: 10,
          });
        }
      }
    }

    // 4. Keyframe desktop screenshots (Purple markers)
    for (const kf of keyframes || []) {
      const t = Math.round((kf.relative_sec || 0) * 10) / 10;
      const pct = Math.min(99, Math.max(1, (t / duration) * 100));
      list.push({
        left: `${pct.toFixed(1)}%`,
        color: 'purple',
        title: `[KEYFRAME] Screenshot: ${kf.label || 'Desktop'} (T+${t.toFixed(1)}s)`,
        time: t,
        zIndex: 14,
      });
    }

    return list;
  }, [events, networkSinks, keyframes, duration]);

  const indicatorClass =
    sessionMode === 'standby'
      ? 'vm-live-indicator standby'
      : sessionMode === 'replay'
      ? 'vm-live-indicator replay'
      : 'vm-live-indicator';
  const indicatorLabel =
    sessionMode === 'standby'
      ? 'STANDBY'
      : sessionMode === 'replay'
      ? 'VAULT REPLAY'
      : 'LIVE INTERACTIVE';

  return (
    <div className="vm-player-bar flex items-center justify-between px-3 h-9 bg-[#091724] border-t border-[#143554] text-[11px] font-mono text-[#9bb7d4] select-none z-10">
      {/* Left: Transport & Live Timers */}
      <div className="vm-player-left flex items-center gap-2.5">
        <button
          className="vm-play-btn"
          id="vm-play-toggle"
          onClick={togglePlay}
          title={isPlaying ? 'Pause Detonation' : 'Resume Detonation'}
        >
          {isPlaying ? '⏸' : '▶'}
        </button>
        {isManualStop || totalDuration <= 0 ? (
          <div className="vm-time-display flex items-center gap-1.5 font-mono text-[11px] text-emerald-400 font-bold">
            <span id="vm-live-timer" className="text-emerald-300">
              ⏱ {formatMmSs(currentTime)}
            </span>
            <span className="text-emerald-500/80 font-normal text-[10px]">
              (Manual Stop / ∞)
            </span>
          </div>
        ) : (
          <div className="vm-time-display flex items-center gap-1 font-mono text-[11px] text-white">
            <span id="vm-live-timer" style={{ color: '#00b4d8', fontWeight: 700 }}>
              {formatMmSs(currentTime)}
            </span>
            <span style={{ color: '#557899' }}>/</span>
            <span id="vm-total-timer" style={{ color: '#799ab8' }}>
              {formatMmSs(duration)}
            </span>
          </div>
        )}
        <div className={indicatorClass}>{indicatorLabel}</div>
      </div>

      {/* Center: Interactive Scrubber Track */}
      <div
        className="vm-scrubber-track relative flex-1 cursor-pointer select-none"
        onMouseDown={handleTrackMouseDown}
        ref={trackRef}
        title="Click or drag to seek timeline (0.1s resolution)"
      >
        <div
          className="vm-scrubber-progress pointer-events-none"
          id="vm-scrub-bar"
          style={{ width: `${progressPct}%` }}
        >
          <div className="vm-scrubber-thumb" />
        </div>

        {/* Colored Security Incident Dots on Scrubber */}
        {incidentDots.map((dot, idx) => (
          <div
            key={idx}
            className={`vm-event-dot ${dot.color}`}
            style={{ left: dot.left, zIndex: dot.zIndex }}
            title={dot.title}
            onClick={(e) => {
              e.stopPropagation();
              onSeek(dot.time);
            }}
          />
        ))}
      </div>

      {/* Right: Time Extension & Fullscreen */}
      <div className="vm-player-right relative flex items-center gap-2">
        <button
          className="vm-add-time-btn"
          onClick={() => setShowAddTime((prev) => !prev)}
        >
          ⏱ +60s ▾
        </button>

        {/* Add Time Popover */}
        <div
          className={`add-time-popover ${showAddTime ? 'active' : ''}`}
          id="add-time-popover"
        >
          <div style={{ fontSize: '10px', fontWeight: 700, color: '#799ab8', marginBottom: '4px', padding: '0 4px' }}>
            EXTEND VM SESSION
          </div>
          <div
            className="add-time-opt"
            onClick={() => {
              handleAddTime(60);
              setShowAddTime(false);
            }}
          >
            <span>+60 seconds</span>
            <span style={{ color: '#00b4d8' }}>1 min</span>
          </div>
          <div
            className="add-time-opt"
            onClick={() => {
              handleAddTime(120);
              setShowAddTime(false);
            }}
          >
            <span>+120 seconds</span>
            <span style={{ color: '#00b4d8' }}>2 min</span>
          </div>
          <div
            className="add-time-opt"
            onClick={() => {
              handleAddTime(300);
              setShowAddTime(false);
            }}
          >
            <span>+300 seconds</span>
            <span style={{ color: '#00b4d8' }}>5 min</span>
          </div>
          <div
            className="add-time-opt"
            onClick={() => {
              handleAddTime(600);
              setShowAddTime(false);
            }}
          >
            <span>+600 seconds</span>
            <span style={{ color: '#00b4d8' }}>10 min</span>
          </div>
        </div>

        <button
          className="vm-play-btn"
          onClick={toggleFullscreen}
          title="Fullscreen VM Display"
        >
          ⛶
        </button>
      </div>
    </div>
  );
};
