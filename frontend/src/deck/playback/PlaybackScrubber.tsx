import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import {
  Play,
  Pause,
  RotateCcw,
  FastForward,
  Rewind,
  Radio,
  Clock,
  Camera,
  Activity,
  Layers,
  ChevronRight,
  Sparkles,
} from 'lucide-react';
import { AnalysisEvent, NetworkSinkEntry } from '../../types/telemetry';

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
  onSeek: (time: number) => void;
  onToggleLive: () => void;
  events: AnalysisEvent[];
  networkSinks: NetworkSinkEntry[];
  keyframes?: KeyframeEntry[];
  searchQuery?: string;
}

const SPEED_OPTIONS = [0.5, 1.0, 2.0, 4.0];

function formatTime(seconds: number): string {
  const s = Math.max(0, seconds);
  const mins = Math.floor(s / 60);
  const secs = (s % 60).toFixed(1);
  const formattedMins = mins < 10 ? `0${mins}` : `${mins}`;
  const formattedSecs = parseFloat(secs) < 10 ? `0${secs}` : `${secs}`;
  return `${formattedMins}:${formattedSecs}`;
}

export const PlaybackScrubber: React.FC<PlaybackScrubberProps> = ({
  currentTime,
  totalDuration,
  isLive,
  onSeek,
  onToggleLive,
  events,
  networkSinks,
  keyframes = [],
  searchQuery = '',
}) => {
  const [isPlaying, setIsPlaying] = useState(false);
  const [speed, setSpeed] = useState<number>(1.0);
  const [hoveredEvent, setHoveredEvent] = useState<{
    text: string;
    category: string;
    time: number;
    xPct: number;
    isOcrMatch?: boolean;
  } | null>(null);

  const animFrameRef = useRef<number | null>(null);
  const lastTickTimeRef = useRef<number | null>(null);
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
        const nextTime = currentTime + deltaSec * speed;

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
  }, [isPlaying, speed, currentTime, duration, onSeek]);

  // Jump handlers
  const handleJump = useCallback(
    (offsetSec: number) => {
      const target = Math.max(0, Math.min(duration, currentTime + offsetSec));
      onSeek(target);
    },
    [currentTime, duration, onSeek]
  );

  const togglePlay = useCallback(() => {
    if (isPlaying) {
      setIsPlaying(false);
    } else {
      // If we are live, drop into time travel at current point
      if (isLive) {
        onSeek(currentTime);
      }
      // If at end, loop back to 0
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

  // Compute key events for the timeline ticks (deduplicated / throttled to avoid DOM bloat)
  const timelineTicks = useMemo(() => {
    const ticks: Array<{
      id: string;
      time: number;
      pct: number;
      category: 'process' | 'network' | 'registry' | 'keyframe' | 'other';
      label: string;
      isOcrMatch?: boolean;
      ocrText?: string;
      matchedSnippet?: string;
    }> = [];

    // Sample events
    for (const ev of events) {
      const t = ev.relative_sec;
      if (t < 0 || t > duration) continue;
      const pct = (t / duration) * 100;

      let cat: 'process' | 'network' | 'registry' | 'other' = 'other';
      if (ev.category === 'process') cat = 'process';
      else if (ev.category === 'network') cat = 'network';
      else if (
        ev.category === 'registry' ||
        ev.category === 'memory' ||
        (ev.type && (ev.type.startsWith('registry:') || ev.type.startsWith('memory:')))
      ) {
        cat = 'registry';
      }

      ticks.push({
        id: `ev_${ev.seq}_${t}`,
        time: t,
        pct,
        category: cat,
        label: `${ev.action} (${ev.actor.exe || ev.target?.path || ev.target?.domain || 'system'})`,
      });
    }

    const cleanQuery = searchQuery ? searchQuery.trim().toLowerCase() : '';

    // Keyframes
    for (let i = 0; i < keyframes.length; i++) {
      const kf = keyframes[i];
      const t = kf.relative_sec;
      if (t < 0 || t > duration) continue;
      const pct = (t / duration) * 100;
      const ocr = kf.ocr_text || '';
      const isOcrMatch = Boolean(cleanQuery && ocr.toLowerCase().includes(cleanQuery));

      let matchedSnippet = '';
      if (isOcrMatch && cleanQuery) {
        const pos = ocr.toLowerCase().indexOf(cleanQuery);
        const start = Math.max(0, pos - 20);
        const end = Math.min(ocr.length, pos + cleanQuery.length + 20);
        matchedSnippet = ocr.slice(start, end).replace(/\n/g, ' ').trim();
      }

      ticks.push({
        id: `kf_${i}_${t}`,
        time: t,
        pct,
        category: 'keyframe',
        label: isOcrMatch
          ? `📸 Keyframe T+${t.toFixed(1)}s: Matched text: "...${matchedSnippet}..."`
          : `Snapshot: ${kf.label || `T+${t.toFixed(1)}s`}`,
        isOcrMatch,
        ocrText: ocr,
        matchedSnippet,
      });
    }

    return ticks;
  }, [events, keyframes, duration, searchQuery]);

  // Count sliced events at current time
  const slicedEventsCount = useMemo(() => {
    return events.filter((e) => e.relative_sec <= currentTime).length;
  }, [events, currentTime]);

  const nearestKeyframe = useMemo(() => {
    if (!keyframes || keyframes.length === 0) return null;
    return keyframes.reduce((prev, curr) =>
      Math.abs(curr.relative_sec - currentTime) < Math.abs(prev.relative_sec - currentTime)
        ? curr
        : prev
    );
  }, [keyframes, currentTime]);

  const progressPct = Math.min(100, Math.max(0, (currentTime / duration) * 100));

  return (
    <div className="relative border-t border-subtle bg-surface/95 backdrop-blur-md px-3 py-2 text-xs font-mono select-none flex flex-col gap-1.5 shadow-2xl z-20">
      {/* Top Track Area: Time slider & Event density markers */}
      <div className="relative w-full flex flex-col pt-1">
        {/* Hover Popover Tooltip */}
        {hoveredEvent && (
          <div
            className={`absolute -top-7 -translate-x-1/2 z-30 pointer-events-none px-2 py-0.5 rounded border text-[10px] shadow-xl whitespace-nowrap flex items-center gap-1.5 ${
              hoveredEvent.isOcrMatch
                ? 'bg-amber-950/95 border-amber-400 text-amber-200 ring-1 ring-amber-500/50 shadow-[0_0_12px_rgba(251,191,36,0.4)]'
                : 'bg-slate-900 border-slate-700 text-slate-200'
            }`}
            style={{ left: `${hoveredEvent.xPct}%` }}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                hoveredEvent.isOcrMatch
                  ? 'bg-amber-400 animate-pulse'
                  : hoveredEvent.category === 'process'
                  ? 'bg-rose-500'
                  : hoveredEvent.category === 'network'
                  ? 'bg-cyan-400'
                  : hoveredEvent.category === 'registry'
                  ? 'bg-amber-400'
                  : hoveredEvent.category === 'keyframe'
                  ? 'bg-purple-400'
                  : 'bg-slate-400'
              }`}
            />
            {hoveredEvent.isOcrMatch ? (
              <span className="font-mono font-medium">{hoveredEvent.text}</span>
            ) : (
              <>
                <span className="text-cyan-300 font-bold">T+{hoveredEvent.time.toFixed(1)}s:</span>
                <span>{hoveredEvent.text}</span>
              </>
            )}
          </div>
        )}

        {/* Track Bar with Tick Markers */}
        <div className="relative w-full h-3 flex items-center group cursor-pointer">
          {/* Base Track */}
          <div className="w-full h-1.5 rounded-full bg-slate-800/80 overflow-hidden relative">
            {/* Progress Fill */}
            <div
              className={`h-full transition-[width] duration-75 ${
                isLive
                  ? 'bg-gradient-to-r from-cyan-500 to-emerald-400'
                  : 'bg-gradient-to-r from-indigo-500 to-cyan-400'
              }`}
              style={{ width: `${progressPct}%` }}
            />
          </div>

          {/* Event Tick Overlay */}
          <div className="absolute inset-0 pointer-events-none">
            {timelineTicks.map((tick: any) => (
              <div
                key={tick.id}
                className={`absolute top-0 bottom-0 w-1 -translate-x-1/2 flex items-center justify-center opacity-85 hover:opacity-100 transition-opacity`}
                style={{ left: `${tick.pct}%` }}
                onMouseEnter={() =>
                  setHoveredEvent({
                    text: tick.label,
                    category: tick.category,
                    time: tick.time,
                    xPct: tick.pct,
                    isOcrMatch: tick.isOcrMatch,
                  })
                }
                onMouseLeave={() => setHoveredEvent(null)}
              >
                {tick.category === 'keyframe' ? (
                  tick.isOcrMatch ? (
                    <div
                      onClick={(e) => {
                        e.stopPropagation();
                        onSeek(tick.time);
                      }}
                      className="h-3 w-3 rounded-full bg-amber-400 ring-2 ring-amber-300 shadow-[0_0_12px_rgba(251,191,36,1)] scale-125 animate-pulse cursor-pointer pointer-events-auto"
                      title={tick.label}
                    />
                  ) : (
                    <div
                      onClick={(e) => {
                        e.stopPropagation();
                        onSeek(tick.time);
                      }}
                      className="h-2 w-2 rounded-full bg-purple-400 ring-2 ring-purple-900/60 shadow-[0_0_8px_rgba(192,132,252,0.8)] cursor-pointer pointer-events-auto"
                      title={tick.label}
                    />
                  )
                ) : (
                  <div
                    className={`h-2.5 w-1 rounded-full ${
                      tick.category === 'process'
                        ? 'bg-rose-500 shadow-[0_0_6px_rgba(244,63,94,0.7)]'
                        : tick.category === 'network'
                        ? 'bg-cyan-400 shadow-[0_0_6px_rgba(6,182,212,0.7)]'
                        : tick.category === 'registry'
                        ? 'bg-amber-400 shadow-[0_0_6px_rgba(245,158,11,0.7)]'
                        : 'bg-slate-400'
                    }`}
                  />
                )}
              </div>
            ))}
          </div>

          {/* Interactive Range Input Overlay */}
          <input
            type="range"
            min={0}
            max={duration}
            step={0.1}
            value={currentTime}
            onChange={(e) => {
              const val = parseFloat(e.target.value);
              onSeek(val);
            }}
            className="absolute inset-0 w-full h-full opacity-0 cursor-ew-resize z-10"
            title="Drag to Scrub Playback Timeline"
          />

          {/* Playhead Indicator Handle */}
          <div
            className="absolute top-1/2 -translate-y-1/2 -translate-x-1/2 pointer-events-none transition-transform duration-75"
            style={{ left: `${progressPct}%` }}
          >
            <div className="h-3.5 w-3.5 rounded-full bg-white shadow-lg ring-2 ring-cyan-500 flex items-center justify-center">
              <div className="h-1.5 w-1.5 rounded-full bg-cyan-600" />
            </div>
          </div>
        </div>
      </div>

      {/* Bottom Transport Controls Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
        {/* Left: Mode Toggle & Transport Actions */}
        <div className="flex items-center gap-1.5">
          {/* Mode Badge / Toggle */}
          {isLive ? (
            <button
              onClick={() => onSeek(currentTime)}
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-400 text-[11px] font-bold transition-all shadow-sm"
              title="Click to Pause and Enter Time Travel Scrubbing"
            >
              <span className="relative flex h-2 w-2">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500" />
              </span>
              <span>LIVE FOLLOW</span>
            </button>
          ) : (
            <button
              onClick={onToggleLive}
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-emerald-500/20 border border-amber-500/50 hover:border-emerald-500/40 text-amber-300 hover:text-emerald-300 text-[11px] font-bold transition-all shadow-sm group"
              title="Click to Exit Time Travel and Return to Live Stream"
            >
              <Clock className="h-3.5 w-3.5 text-amber-400 group-hover:hidden" />
              <Radio className="h-3.5 w-3.5 text-emerald-400 hidden group-hover:inline" />
              <span className="group-hover:hidden">TIME TRAVEL</span>
              <span className="hidden group-hover:inline">RETURN TO LIVE</span>
            </button>
          )}

          <span className="w-px h-3.5 bg-slate-800 mx-0.5" />

          {/* Jump -5s */}
          <button
            onClick={() => handleJump(-5)}
            className="h-7 w-7 flex items-center justify-center rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white transition-colors"
            title="Rewind 5 Seconds (-5s)"
          >
            <Rewind className="h-3.5 w-3.5" />
          </button>

          {/* Play / Pause */}
          <button
            onClick={togglePlay}
            className={`h-7 px-3 rounded-lg flex items-center gap-1.5 font-mono text-xs font-bold transition-all shadow-sm ${
              isPlaying
                ? 'bg-amber-500 hover:bg-amber-400 text-slate-950 shadow-amber-500/20'
                : 'bg-cyan-500 hover:bg-cyan-400 text-slate-950 shadow-cyan-500/20'
            }`}
            title={isPlaying ? 'Pause Playback (Space)' : 'Play Playback (Space)'}
          >
            {isPlaying ? (
              <>
                <Pause className="h-3 w-3 fill-current" />
                <span>Pause</span>
              </>
            ) : (
              <>
                <Play className="h-3 w-3 fill-current" />
                <span>Play</span>
              </>
            )}
          </button>

          {/* Jump +5s */}
          <button
            onClick={() => handleJump(5)}
            className="h-7 w-7 flex items-center justify-center rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-white transition-colors"
            title="Fast Forward 5 Seconds (+5s)"
          >
            <FastForward className="h-3.5 w-3.5" />
          </button>

          {/* Reset to T+0s */}
          <button
            onClick={() => onSeek(0)}
            className="h-7 w-7 flex items-center justify-center rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-white transition-colors"
            title="Jump to Start (T+0.0s)"
          >
            <RotateCcw className="h-3.5 w-3.5" />
          </button>

          {/* Playback Speed Pills */}
          <div className="flex items-center gap-0.5 ml-1 bg-inset p-0.5 rounded-lg border border-subtle">
            {SPEED_OPTIONS.map((s) => (
              <button
                key={s}
                onClick={() => setSpeed(s)}
                className={`px-1.5 py-0.5 rounded text-[10px] font-bold transition-colors ${
                  speed === s
                    ? 'bg-cyan-500 text-slate-950 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {s}x
              </button>
            ))}
          </div>
        </div>

        {/* Right: Timestamp Readout & Telemetry Density Counters */}
        <div className="flex items-center gap-3 text-[11px]">
          {/* Nearest Keyframe Pill */}
          {nearestKeyframe && (
            <div className="hidden sm:flex items-center gap-1 px-2 py-0.5 rounded bg-purple-500/15 border border-purple-500/30 text-purple-300 text-[10px]">
              <Camera className="h-3 w-3" />
              <span>
                Keyframe T+{nearestKeyframe.relative_sec.toFixed(1)}s ({nearestKeyframe.label || 'Snap'})
              </span>
            </div>
          )}

          {/* Filtered Event Slice Count */}
          <div className="flex items-center gap-1.5 text-slate-400">
            <Activity className="h-3.5 w-3.5 text-cyan-400" />
            <span>
              <strong className="text-white font-mono">{slicedEventsCount}</strong> / {events.length} Events
            </span>
          </div>

          {/* Digital Clock Display */}
          <div className="flex items-center gap-1 px-2.5 py-1 rounded-lg bg-inset border border-subtle font-mono text-cyan-300 font-bold">
            <Clock className="h-3.5 w-3.5 text-cyan-400" />
            <span>T+{formatTime(currentTime)}</span>
            <span className="text-slate-500">/</span>
            <span className="text-slate-400">{formatTime(duration)}</span>
          </div>
        </div>
      </div>
    </div>
  );
};
