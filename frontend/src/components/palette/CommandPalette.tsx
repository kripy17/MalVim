import React, { useState, useEffect, useRef, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Search,
  Monitor,
  Database,
  Split,
  SearchCode,
  Crosshair,
  Server,
  FileText,
  Wrench,
  Plus,
  Radio,
  Key,
  Shield,
  Activity,
  Zap,
  HelpCircle,
  Clock,
  Flame,
  ArrowRight,
} from 'lucide-react';
import { useTelemetryContext } from '../../context/TelemetryContext';

interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
}

interface PaletteCommand {
  id: string;
  title: string;
  description: string;
  category: 'Navigation' | 'Active Session' | 'Forensic Actions';
  icon: any;
  action: () => void;
  keywords?: string[];
  shortcut?: string;
}

export const CommandPalette: React.FC<CommandPaletteProps> = ({ isOpen, onClose }) => {
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [query, setQuery] = useState<string>('');
  const [selectedIndex, setSelectedIndex] = useState<number>(0);

  const {
    session,
    processTree,
    setShowDetonateModal,
    setShowHotkeyHelpModal,
    setSelectedPid,
  } = useTelemetryContext();

  // Reset query and focus input on open
  useEffect(() => {
    if (isOpen) {
      setQuery('');
      setSelectedIndex(0);
      setTimeout(() => inputRef.current?.focus(), 50);
    }
  }, [isOpen]);

  // Build command catalogue
  const commands: PaletteCommand[] = useMemo(() => {
    const list: PaletteCommand[] = [
      // Navigation
      {
        id: 'nav_cockpit',
        title: 'Interactive Cockpit',
        description: 'QEMU/KVM live dual-deck analyst environment',
        category: 'Navigation',
        icon: Monitor,
        shortcut: '3',
        action: () => {
          navigate('/sandbox');
          onClose();
        },
      },
      {
        id: 'nav_vault',
        title: 'Threat Vault',
        description: 'SQLite indexed sample vault and historical IOC search',
        category: 'Navigation',
        icon: Database,
        shortcut: '2',
        action: () => {
          navigate('/vault');
          onClose();
        },
      },
      {
        id: 'nav_differential',
        title: 'Differential Detonation Matrix',
        description: 'Multi-environment DAG diffing & evasion detection',
        category: 'Navigation',
        icon: Split,
        action: () => {
          navigate('/differential');
          onClose();
        },
      },
      {
        id: 'nav_retro_hunt',
        title: 'Retroactive Rule Hunter',
        description: 'Parallel Sigma & YARA rule evaluation across historical sessions',
        category: 'Navigation',
        icon: SearchCode,
        action: () => {
          navigate('/tools/retro-hunt');
          onClose();
        },
      },
      {
        id: 'nav_purple_team',
        title: 'ATT&CK Purple Team Benchmark',
        description: '11-technique Atomic Red Team matrix and coverage scoring',
        category: 'Navigation',
        icon: Crosshair,
        action: () => {
          navigate('/tools/purple-team');
          onClose();
        },
      },
      {
        id: 'nav_cluster',
        title: 'Cluster & Standby VM Pools',
        description: 'Sub-500ms pre-warmed pools, priority queue & Threat Harvester',
        category: 'Navigation',
        icon: Server,
        action: () => {
          navigate('/tools/cluster');
          onClose();
        },
      },
      {
        id: 'nav_report',
        title: 'Executive Forensic Dossier',
        description: 'Comprehensive analysis report with server PDF export',
        category: 'Navigation',
        icon: FileText,
        shortcut: '4',
        action: () => {
          navigate('/report');
          onClose();
        },
      },
      {
        id: 'nav_cyberchef',
        title: 'CyberChef Studio',
        description: 'Offline recipe deobfuscation and encoding analysis',
        category: 'Navigation',
        icon: Wrench,
        action: () => {
          navigate('/tools/cyberchef');
          onClose();
        },
      },

      // Forensic Actions
      {
        id: 'act_detonate',
        title: 'New Detonation Analysis',
        description: 'Upload sample or target URL for ephemeral microVM execution',
        category: 'Forensic Actions',
        icon: Plus,
        shortcut: '+',
        action: () => {
          onClose();
          setShowDetonateModal(true);
        },
      },
      {
        id: 'act_dump_memory',
        title: 'Capture Memory Dump (Volatility 3)',
        description: 'Trigger QMP dump-guest-memory for DKOM & malfind inspection',
        category: 'Forensic Actions',
        icon: Shield,
        action: () => {
          if (session.id && session.id !== 'standby') {
            fetch(`/api/v1/sessions/${session.id}/memory/dump`, { method: 'POST' }).catch(() => {});
          }
          navigate('/sandbox');
          onClose();
        },
      },
      {
        id: 'act_harvester',
        title: 'Trigger OSINT Threat Feed Crawl',
        description: 'Ingest newly reported samples from MalwareBazaar & ThreatFox',
        category: 'Forensic Actions',
        icon: Radio,
        action: () => {
          fetch('/api/v1/cluster/harvester/poll', { method: 'POST' }).catch(() => {});
          navigate('/tools/cluster');
          onClose();
        },
      },
      {
        id: 'act_help',
        title: 'Keyboard Shortcuts Help',
        description: 'Open full hotkey reference modal',
        category: 'Forensic Actions',
        icon: HelpCircle,
        shortcut: '?',
        action: () => {
          onClose();
          setShowHotkeyHelpModal(true);
        },
      },
    ];

    // Add Active Process Pivots if a session is loaded
    if (session.id !== 'standby' && processTree && processTree.length > 0) {
      const walk = (nodes: any[]) => {
        for (const n of nodes) {
          list.push({
            id: `proc_jump_${n.pid}`,
            title: `Jump to Process: ${n.comm || n.cmdline || `PID ${n.pid}`}`,
            description: `Filter cockpit causality views to PID ${n.pid}`,
            category: 'Active Session',
            icon: Activity,
            keywords: [String(n.pid), n.comm || '', n.cmdline || ''],
            action: () => {
              if (setSelectedPid) setSelectedPid(n.pid);
              navigate('/sandbox');
              onClose();
            },
          });
          if (n.children && n.children.length > 0) walk(n.children);
        }
      };
      walk(processTree.slice(0, 8));
    }

    return list;
  }, [session.id, processTree, navigate, onClose, setShowDetonateModal, setShowHotkeyHelpModal, setSelectedPid]);

  // Filter commands by search query
  const filteredCommands = useMemo(() => {
    if (!query.trim()) return commands;
    const q = query.toLowerCase();
    return commands.filter(
      (cmd) =>
        cmd.title.toLowerCase().includes(q) ||
        cmd.description.toLowerCase().includes(q) ||
        cmd.category.toLowerCase().includes(q) ||
        (cmd.keywords && cmd.keywords.some((k) => k.toLowerCase().includes(q)))
    );
  }, [commands, query]);

  // Keyboard navigation inside palette
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (!isOpen) return;

      if (e.key === 'ArrowDown') {
        e.preventDefault();
        setSelectedIndex((idx) => (idx + 1) % Math.max(1, filteredCommands.length));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setSelectedIndex((idx) => (idx - 1 + filteredCommands.length) % Math.max(1, filteredCommands.length));
      } else if (e.key === 'Enter') {
        e.preventDefault();
        const selected = filteredCommands[selectedIndex];
        if (selected) selected.action();
      } else if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, filteredCommands, selectedIndex, onClose]);

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-24 bg-black/80 backdrop-blur-md p-4 animate-in fade-in duration-150">
      <div
        className="bg-[#09121E] border border-[#1b3d62] rounded-2xl w-full max-w-xl shadow-[0_10px_40px_rgba(0,0,0,0.8)] overflow-hidden flex flex-col font-mono text-xs"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Search Bar Input */}
        <div className="flex items-center px-4 py-3 border-b border-[#14304e] gap-3 bg-[#060c14]">
          <Search className="h-4 w-4 text-cyan-400 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            placeholder="Type a command, navigation view, or PID..."
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIndex(0);
            }}
            className="w-full bg-transparent text-slate-100 placeholder-slate-500 focus:outline-none text-sm font-sans"
          />
          <span className="text-[10px] text-slate-500 border border-slate-800 px-1.5 py-0.5 rounded font-mono">
            ESC
          </span>
        </div>

        {/* Results List */}
        <div className="max-h-96 overflow-y-auto p-2 divide-y divide-slate-800/40">
          {filteredCommands.length === 0 ? (
            <div className="p-8 text-center text-slate-500 italic font-sans">
              No matching forensic actions or views found for "{query}".
            </div>
          ) : (
            filteredCommands.map((cmd, idx) => {
              const Icon = cmd.icon;
              const isSelected = idx === selectedIndex;
              return (
                <div
                  key={cmd.id}
                  onClick={cmd.action}
                  onMouseEnter={() => setSelectedIndex(idx)}
                  className={`flex items-center justify-between p-2.5 rounded-xl cursor-pointer transition-colors ${
                    isSelected ? 'bg-cyan-500/15 border border-cyan-500/30 text-white' : 'hover:bg-slate-800/50 text-slate-300'
                  }`}
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <div
                      className={`p-2 rounded-lg shrink-0 ${
                        isSelected ? 'bg-cyan-500/20 text-cyan-400' : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      <Icon className="h-4 w-4" />
                    </div>
                    <div className="min-w-0">
                      <div className="font-bold flex items-center gap-2 truncate">
                        <span className="truncate">{cmd.title}</span>
                        <span className="text-[9px] uppercase px-1.5 py-0.2 rounded bg-slate-800/80 text-slate-400 font-sans">
                          {cmd.category}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 font-sans truncate">{cmd.description}</div>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0 ml-3">
                    {cmd.shortcut && (
                      <span className="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-[10px] text-slate-400 font-bold">
                        {cmd.shortcut}
                      </span>
                    )}
                    <ArrowRight className={`h-3.5 w-3.5 ${isSelected ? 'text-cyan-400' : 'text-slate-600'}`} />
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* Footer Navigation Hints */}
        <div className="p-2 px-4 bg-[#050911] border-t border-[#14304e] flex items-center justify-between text-[10px] text-slate-500">
          <div className="flex items-center gap-3">
            <span>↑↓ Navigate</span>
            <span>↵ Select</span>
            <span>ESC Close</span>
          </div>
          <span className="text-cyan-400/80 font-semibold">OpenWare ⌘K Quick Action Engine</span>
        </div>
      </div>
    </div>
  );
};
