import React, { useState, useRef, useEffect } from 'react';
import { getPivotsForIndicator, ThreatIntelPivot } from '../../utils/threatIntelPivots';

interface IntelPivotDropdownProps {
  value: string;
  type: 'hash' | 'ip' | 'domain' | 'url';
  label?: string;
  compact?: boolean;
  className?: string;
}

export const IntelPivotDropdown: React.FC<IntelPivotDropdownProps> = ({
  value,
  type,
  label = 'Pivot ▾',
  compact = false,
  className = '',
}) => {
  const [isOpen, setIsOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const pivots: ThreatIntelPivot[] = getPivotsForIndicator(type, value);

  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setIsOpen(false);
      }
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setIsOpen(false);
      }
    };

    if (isOpen) {
      document.addEventListener('mousedown', handleClickOutside);
      document.addEventListener('keydown', handleKeyDown);
    }
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen]);

  if (!value || pivots.length === 0) {
    return null;
  }

  const categoryColor: Record<string, string> = {
    scanner: 'text-cyan-400 bg-cyan-950/60 border-cyan-800/60',
    reputation: 'text-amber-400 bg-amber-950/60 border-amber-800/60',
    sandbox: 'text-purple-400 bg-purple-950/60 border-purple-800/60',
    whois: 'text-emerald-400 bg-emerald-950/60 border-emerald-800/60',
    dns: 'text-blue-400 bg-blue-950/60 border-blue-800/60',
  };

  return (
    <div className={`relative inline-flex shrink-0 text-left ${className}`} ref={containerRef}>
      <button
        type="button"
        onClick={() => setIsOpen(!isOpen)}
        className={`inline-flex items-center gap-1 whitespace-nowrap shrink-0 font-mono font-medium rounded transition-colors focus:outline-none focus:ring-1 focus:ring-cyan-500 ${
          compact
            ? 'px-1.5 py-0.5 text-[10px] bg-slate-800/80 hover:bg-slate-700/80 text-cyan-300 border border-slate-700/80'
            : 'px-2 py-1 text-xs bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 shadow-sm'
        }`}
        title={`External threat intelligence pivots for ${value}`}
        aria-expanded={isOpen}
      >
        <span className="text-[11px]">🌐</span>
        <span>{label}</span>
      </button>

      {isOpen && (
        <div className="absolute right-0 mt-1 w-64 rounded-md shadow-2xl bg-slate-900 border border-slate-700 ring-1 ring-black/50 z-50 overflow-hidden divide-y divide-slate-800 animate-in fade-in zoom-in-95 duration-100">
          <div className="px-3 py-2 bg-slate-950/80 text-[11px] text-slate-400 flex items-center justify-between">
            <span className="font-mono uppercase font-semibold text-cyan-400">{type} Pivot</span>
            <span className="font-mono text-[10px] truncate max-w-[120px] text-slate-300" title={value}>
              {value}
            </span>
          </div>

          <div className="py-1 max-h-60 overflow-y-auto">
            {pivots.map((pivot) => (
              <a
                key={pivot.name}
                href={pivot.url}
                target="_blank"
                rel="noopener noreferrer"
                onClick={() => setIsOpen(false)}
                className="group flex flex-col px-3 py-2 text-xs hover:bg-slate-800/70 transition-colors"
              >
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-slate-200 group-hover:text-cyan-300 flex items-center gap-1">
                    {pivot.name}
                    <span className="text-[10px] opacity-60">↗</span>
                  </span>
                  <span
                    className={`text-[9px] px-1.5 py-0.2 rounded border font-mono uppercase ${
                      categoryColor[pivot.category] || 'text-slate-400 bg-slate-800'
                    }`}
                  >
                    {pivot.category}
                  </span>
                </div>
                <span className="text-[10px] text-slate-400 mt-0.5 line-clamp-1">
                  {pivot.description}
                </span>
              </a>
            ))}
          </div>

          <div className="px-3 py-1.5 bg-slate-950/60 text-[10px] text-slate-500 text-right">
            <span>Air-Gapped 1-Click Outbound</span>
          </div>
        </div>
      )}
    </div>
  );
};
