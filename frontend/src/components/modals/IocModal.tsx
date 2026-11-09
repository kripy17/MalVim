import React, { useState, useEffect, useMemo } from 'react';
import { createPortal } from 'react-dom';
import { useTelemetryContext } from '../../context/TelemetryContext';

export interface IocModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const IocModal: React.FC<IocModalProps> = ({ isOpen, onClose }) => {
  const { session, events, networkSinks, verdict } = useTelemetryContext();
  const [filter, setFilter] = useState<'ALL' | 'HASH' | 'NET' | 'REG'>('ALL');
  const [copyStatus, setCopyStatus] = useState<string | null>(null);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    if (isOpen) {
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  const allIocs = useMemo(() => {
    const items: Array<{
      type: string;
      cat: 'HASH' | 'NET' | 'REG';
      val: string;
      rep: string;
      proc: string;
    }> = [];

    const sampleName = session.sample?.name || 'sample.bin';
    const repText = (verdict?.score ?? 0) >= 70 ? 'Malicious (100)' : (verdict?.score ?? 0) >= 30 ? 'Suspicious (65)' : 'Clean (0)';

    if (session.sample?.sha256) {
      items.push({
        type: 'SHA256',
        cat: 'HASH',
        val: session.sample.sha256,
        rep: repText,
        proc: `${sampleName} (Initial Binary)`,
      });
    }
    if (session.sample?.md5) {
      items.push({
        type: 'MD5',
        cat: 'HASH',
        val: session.sample.md5,
        rep: repText,
        proc: `${sampleName} (Initial Binary)`,
      });
    }

    if (networkSinks && networkSinks.length > 0) {
      networkSinks.forEach((s) => {
        const isDns = s.type === 'dns';
        const isUrl = s.request.startsWith('http://') || s.request.startsWith('https://');
        items.push({
          type: isDns ? 'DOMAIN' : isUrl ? 'URL' : 'IPv4',
          cat: 'NET',
          val: s.request,
          rep: s.ids_alerts?.[0]?.name || (s.status === 'sinked' ? 'C2 Sink' : 'Network Connection'),
          proc: `${sampleName} (PID 1001)`,
        });
      });
    }

    if (events && events.length > 0) {
      events.forEach((e) => {
        const category = e.category || '';
        const procName = e.actor?.exe || sampleName;
        const pid = e.actor?.pid ? ` (PID ${e.actor.pid})` : '';

        if (category === 'file') {
          const path = e.target?.path || e.target?.description;
          if (path && !items.some((i) => i.val === path)) {
            items.push({
              type: 'FILE',
              cat: 'REG',
              val: path,
              rep: e.severity === 'malicious' ? 'Malicious Drop' : 'Dropped Artifact',
              proc: `${procName}${pid}`,
            });
          }
        } else if (category === 'registry') {
          const key = e.target?.path || e.target?.rule || e.target?.description;
          if (key && !items.some((i) => i.val === key)) {
            items.push({
              type: 'REGISTRY',
              cat: 'REG',
              val: key,
              rep: 'Persistence / Config',
              proc: `${procName}${pid}`,
            });
          }
        }
      });
    }

    return items;
  }, [session, events, networkSinks]);

  if (!isOpen) return null;

  const hashCount = allIocs.filter((i) => i.cat === 'HASH').length;
  const netCount = allIocs.filter((i) => i.cat === 'NET').length;
  const regCount = allIocs.filter((i) => i.cat === 'REG').length;

  const filteredIocs = allIocs.filter((item) => {
    if (filter === 'ALL') return true;
    return item.cat === filter;
  });

  const handleCopy = (text: string) => {
    navigator.clipboard?.writeText(text);
    setCopyStatus(`Copied: ${text.slice(0, 20)}...`);
    setTimeout(() => setCopyStatus(null), 2000);
  };

  const handleCopyAll = () => {
    const csv = ['TYPE,INDICATOR VALUE,REPUTATION,SOURCE PROCESS']
      .concat(allIocs.map((i) => `"${i.type}","${i.val}","${i.rep}","${i.proc}"`))
      .join('\n');
    navigator.clipboard?.writeText(csv);
    setCopyStatus(`All ${allIocs.length} IOC indicators copied as CSV`);
    setTimeout(() => setCopyStatus(null), 2500);
  };

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="ioc-modal-title"
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-sm flex items-center justify-center z-[1000] p-4 select-none animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[1040px] h-[680px] max-h-[90vh] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden font-mono"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-12 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-5 text-sm font-bold text-white flex-shrink-0">
          <div className="flex items-center gap-2">
            <span className="text-[#00b4d8] text-base">🔍</span>
            <span id="ioc-modal-title">Threat Indicators of Compromise (IOCs)</span>
            <span className="bg-[#143554] text-[#00b4d8] text-[10px] font-bold px-2 py-0.5 rounded ml-2">
              {allIocs.length} DETECTED
            </span>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-white text-lg cursor-pointer px-1"
            aria-label="Close"
          >
            &times;
          </button>
        </div>

        {/* Filter Strip */}
        <div className="h-11 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-4 flex-shrink-0">
          <div className="flex gap-2">
            <button
              onClick={() => setFilter('ALL')}
              className={`text-xs px-2.5 py-1 rounded font-bold cursor-pointer transition-colors ${
                filter === 'ALL' ? 'bg-[#00b4d8] text-black' : 'bg-[#143554] text-slate-300 hover:text-white'
              }`}
            >
              All ({allIocs.length})
            </button>
            <button
              onClick={() => setFilter('HASH')}
              className={`text-xs px-2.5 py-1 rounded font-bold cursor-pointer transition-colors ${
                filter === 'HASH' ? 'bg-[#00b4d8] text-black' : 'bg-[#143554] text-slate-300 hover:text-white'
              }`}
            >
              Hashes ({hashCount})
            </button>
            <button
              onClick={() => setFilter('NET')}
              className={`text-xs px-2.5 py-1 rounded font-bold cursor-pointer transition-colors ${
                filter === 'NET' ? 'bg-[#00b4d8] text-black' : 'bg-[#143554] text-slate-300 hover:text-white'
              }`}
            >
              Network ({netCount})
            </button>
            <button
              onClick={() => setFilter('REG')}
              className={`text-xs px-2.5 py-1 rounded font-bold cursor-pointer transition-colors ${
                filter === 'REG' ? 'bg-[#00b4d8] text-black' : 'bg-[#143554] text-slate-300 hover:text-white'
              }`}
            >
              Registry / Files ({regCount})
            </button>
          </div>
          <div className="flex items-center gap-3">
            {copyStatus && <span className="text-[11px] text-emerald-400 font-bold">{copyStatus}</span>}
            <button
              onClick={handleCopyAll}
              disabled={allIocs.length === 0}
              className="bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-xs font-semibold px-3 py-1 rounded cursor-pointer transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
            >
              📋 Copy All (CSV)
            </button>
          </div>
        </div>

        {/* IOC Table */}
        <div className="flex-1 overflow-y-auto">
          <table className="w-full text-xs text-[#cfddec]">
            <thead>
              <tr className="bg-[#071524] border-b border-[#143554] text-[#799ab8] text-[11px] sticky top-0">
                <th className="text-left p-3">TYPE</th>
                <th className="text-left p-3">INDICATOR VALUE</th>
                <th className="text-left p-3">REPUTATION</th>
                <th className="text-left p-3">SOURCE PROCESS</th>
                <th className="text-left p-3">ACTION</th>
              </tr>
            </thead>
            <tbody>
              {filteredIocs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="p-12 text-center text-xs text-[#799ab8]">
                    No Indicators of Compromise recorded for this session
                  </td>
                </tr>
              ) : (
                filteredIocs.map((row, idx) => (
                  <tr key={idx} className="border-b border-[#143554]/40 hover:bg-[#00b4d8]/5 transition-colors">
                    <td className="p-3 font-mono font-bold text-[#00b4d8]">{row.type}</td>
                    <td className="p-3 font-mono text-white select-all break-all">{row.val}</td>
                    <td className="p-3 font-bold text-[#e74c3c]">{row.rep}</td>
                    <td className="p-3 text-slate-300 font-sans">{row.proc}</td>
                    <td className="p-3">
                      <button
                        onClick={() => handleCopy(row.val)}
                        className="bg-[#143554] hover:bg-[#1b4975] text-white text-[11px] px-2 py-0.5 rounded cursor-pointer transition-colors"
                      >
                        Copy
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="h-12 bg-[#071524] border-t border-[#143554] flex items-center justify-between px-4 flex-shrink-0">
          <span className="text-[11px] text-[#799ab8]">
            Total {allIocs.length} IOC {allIocs.length === 1 ? 'indicator' : 'indicators'} mapped to MITRE ATT&CK Matrix
          </span>
          <button
            onClick={onClose}
            className="bg-[#143554] hover:bg-[#1b4975] text-white text-xs font-semibold px-3 py-1 rounded cursor-pointer transition-colors"
          >
            Close
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
};
