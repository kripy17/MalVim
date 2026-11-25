import React from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { useTelemetryContext } from '../../context/TelemetryContext';

interface PersistentLiveVmPillProps {
  className?: string;
  forceShow?: boolean;
}

export const PersistentLiveVmPill: React.FC<PersistentLiveVmPillProps> = ({
  className = '',
  forceShow = false,
}) => {
  const navigate = useNavigate();
  const location = useLocation();
  const { session } = useTelemetryContext();

  const isLive = Boolean(
    session &&
    session.id &&
    session.id !== 'standby' &&
    session.status !== 'completed' &&
    session.status !== 'terminating' &&
    (session.status === 'running' ||
      session.status === 'interacting' ||
      session.timeRemainingSec > 0 ||
      session.isManualStop)
  );

  // If not live and not forced, hide
  if (!isLive && !forceShow) {
    return null;
  }

  const sampleName = session.sample?.name || 'sample.bin';
  let timeText = '00:00';
  if (session.isManualStop) {
    timeText = '♾️ Manual';
  } else {
    const mins = Math.max(0, Math.floor(session.timeRemainingSec / 60));
    const secs = Math.max(0, session.timeRemainingSec % 60);
    timeText = `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  }

  const handleJump = (e: React.MouseEvent) => {
    e.stopPropagation();
    if (session.id && session.id !== 'standby') {
      navigate(`/sandbox?session=${encodeURIComponent(session.id)}`);
    } else {
      navigate('/sandbox');
    }
  };

  return (
    <button
      type="button"
      id="persistent-live-vm-pill"
      onClick={handleJump}
      className={`group flex items-center gap-2 px-3 py-1 rounded-full bg-red-950/80 border border-red-500/70 hover:border-red-400 hover:bg-red-900/90 text-red-100 font-mono text-xs font-semibold shadow-[0_0_15px_rgba(239,68,68,0.35)] transition-all cursor-pointer animate-pulse select-none ${className}`}
      title={`Active hypervisor microVM [${sampleName}]. Click to jump directly to live cockpit.`}
    >
      <span className="relative flex h-2 w-2 shrink-0">
        <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-red-400 opacity-75" />
        <span className="relative inline-flex rounded-full h-2 w-2 bg-red-500" />
      </span>
      <span className="text-red-400 font-bold shrink-0">🔴 LIVE VM:</span>
      <span className="text-white max-w-[140px] truncate shrink-0">{sampleName}</span>
      <span className="text-red-200 bg-red-900/70 px-1.5 py-0.5 rounded border border-red-700/60 text-[10.5px] font-bold">
        [{timeText} left]
      </span>
      <span className="text-red-400 group-hover:text-red-200 transition-colors shrink-0">
        - Jump to Cockpit ↗
      </span>
    </button>
  );
};
