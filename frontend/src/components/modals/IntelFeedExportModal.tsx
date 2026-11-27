import React, { useState, useEffect } from 'react';
import {
  X,
  Download,
  Copy,
  Check,
  FileText,
  Shield,
  Terminal,
  Clock,
  Radio,
  FileCode,
  Table,
} from 'lucide-react';

interface IntelFeedExportModalProps {
  isOpen: boolean;
  onClose: () => void;
}

type FeedFormat = 'edl' | 'suricata' | 'csv' | 'json';

interface FormatConfig {
  id: FeedFormat;
  label: string;
  ext: string;
  mime: string;
  endpoint: string;
  icon: any;
  description: string;
}

const FORMAT_CONFIGS: FormatConfig[] = [
  {
    id: 'edl',
    label: 'EDL Blocklist (.txt)',
    ext: 'txt',
    mime: 'text/plain',
    endpoint: '/api/v1/intel/blocklist.txt',
    icon: FileText,
    description: 'Plain-text newline-delimited external dynamic list for firewalls and proxies.',
  },
  {
    id: 'suricata',
    label: 'Suricata Rules (.rules)',
    ext: 'rules',
    mime: 'text/plain',
    endpoint: '/api/v1/intel/rules.suricata',
    icon: Shield,
    description: 'Network intrusion detection and prevention drop rules compatible with Suricata / Snort.',
  },
  {
    id: 'csv',
    label: 'CSV Spreadsheet (.csv)',
    ext: 'csv',
    mime: 'text/csv',
    endpoint: '/api/v1/intel/export/csv',
    icon: Table,
    description: 'Tabular spreadsheet of all indexed indicators, verdict severity, and context tags.',
  },
  {
    id: 'json',
    label: 'JSON Feed (.json)',
    ext: 'json',
    mime: 'application/json',
    endpoint: '/api/v1/intel/search?limit=100',
    icon: FileCode,
    description: 'Structured JSON payload containing indicator telemetry and sample correlations.',
  },
];

export const IntelFeedExportModal: React.FC<IntelFeedExportModalProps> = ({
  isOpen,
  onClose,
}) => {
  const [activeFormat, setActiveFormat] = useState<FeedFormat>('edl');
  const [feedContent, setFeedContent] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [copied, setCopied] = useState<boolean>(false);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && isOpen) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  // Load feed content when active format changes
  useEffect(() => {
    if (!isOpen) return;
    const cfg = FORMAT_CONFIGS.find((f) => f.id === activeFormat);
    if (!cfg) return;

    setLoading(true);
    setCopied(false);
    fetch(cfg.endpoint)
      .then(async (res) => {
        if (cfg.id === 'json') {
          const json = await res.json();
          return JSON.stringify(json, null, 2);
        }
        return res.text();
      })
      .then((text) => setFeedContent(text))
      .catch((err) => setFeedContent(`Error loading feed: ${err.message}`))
      .finally(() => setLoading(false));
  }, [isOpen, activeFormat]);

  if (!isOpen) return null;

  const currentCfg = FORMAT_CONFIGS.find((f) => f.id === activeFormat) || FORMAT_CONFIGS[0];
  const fullFeedUrl = `${window.location.protocol}//${window.location.host}${currentCfg.endpoint}`;

  const handleCopyContent = () => {
    navigator.clipboard.writeText(feedContent);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownload = () => {
    const blob = new Blob([feedContent], { type: currentCfg.mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `openware_c2_feed.${currentCfg.ext}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleCopyCommand = (cmd: string, key: string) => {
    navigator.clipboard.writeText(cmd);
    setCopiedCmd(key);
    setTimeout(() => setCopiedCmd(null), 1500);
  };

  const firewallCommands = [
    {
      label: 'pfSense / pfctl',
      cmd: `curl -s ${fullFeedUrl} | pfctl -t c2_blocklist -T replace -f -`,
    },
    {
      label: 'Linux nftables',
      cmd: `nft add element inet filter c2_blacklist { $(curl -s ${fullFeedUrl} | grep -v '^#' | paste -sd, -) }`,
    },
    {
      label: 'Palo Alto EDL URL',
      cmd: fullFeedUrl,
    },
    {
      label: 'Suricata Rule Ingestion',
      cmd: `curl -s ${window.location.protocol}//${window.location.host}/api/v1/intel/rules.suricata >> /etc/suricata/rules/openware_c2.rules && suricatasc -c reload-rules`,
    },
  ];

  return (
    <div
      id="modal-intel-export-overlay"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-md animate-in fade-in duration-150"
    >
      <div
        id="modal-intel-export"
        className="w-full max-w-3xl bg-[#030712] border border-cyan-500/30 rounded-2xl shadow-2xl shadow-cyan-950/40 text-slate-200 overflow-hidden flex flex-col max-h-[90vh] animate-in zoom-in-95 duration-150"
      >
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-cyan-500/20 bg-slate-950/70">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              <Download className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-base font-bold text-white flex items-center gap-2">
                  <span>Export Threat Intelligence Feeds</span>
                </h2>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-semibold uppercase">
                  Multi-Format
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Enterprise C2 firewall blocklists, Suricata drop rules, and analytical CSV exports
              </p>
            </div>
          </div>
          <button
            id="btn-close-intel-export"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors cursor-pointer"
            title="Close (Esc)"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Format Selector Tabs */}
        <div className="h-12 bg-slate-950/90 border-b border-slate-800 px-6 flex items-center gap-2 flex-shrink-0">
          {FORMAT_CONFIGS.map((f) => {
            const Icon = f.icon;
            const isActive = activeFormat === f.id;
            return (
              <button
                key={f.id}
                id={`tab-feed-${f.id}`}
                onClick={() => setActiveFormat(f.id)}
                className={`px-3.5 py-1.5 rounded-lg text-xs font-mono font-bold flex items-center gap-2 cursor-pointer transition-all ${
                  isActive
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{f.label}</span>
              </button>
            );
          })}
        </div>

        {/* Modal Body */}
        <div className="p-6 overflow-y-auto space-y-4">
          <div className="flex items-center justify-between text-xs font-mono text-slate-400">
            <span>{currentCfg.description}</span>
            <span className="bg-slate-900 px-2 py-0.5 rounded border border-slate-800 text-cyan-400">
              {currentCfg.endpoint}
            </span>
          </div>

          {/* Code / Content Preview */}
          <div className="relative rounded-xl border border-slate-800 bg-slate-950/90 overflow-hidden shadow-inner">
            {loading ? (
              <div className="p-12 text-center text-xs font-mono text-cyan-400 flex items-center justify-center gap-2">
                <Clock className="w-4 h-4 animate-spin" />
                <span>Generating {currentCfg.label} payload...</span>
              </div>
            ) : (
              <textarea
                id="textarea-feed-content"
                readOnly
                value={feedContent}
                rows={11}
                className="w-full bg-transparent p-4 font-mono text-[11px] text-emerald-400/90 resize-none focus:outline-none select-all leading-relaxed whitespace-pre overflow-x-auto"
              />
            )}
          </div>

          {/* Firewall Integration Snippets */}
          <div className="space-y-2 pt-2">
            <span className="text-xs font-mono font-bold text-slate-300 flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-cyan-400" />
              Automated Ingestion Commands:
            </span>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs font-mono">
              {firewallCommands.map((item, idx) => (
                <div
                  key={idx}
                  className="bg-slate-950/70 border border-slate-800 rounded-xl p-2.5 flex flex-col justify-between gap-1.5"
                >
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="font-semibold text-slate-300">{item.label}</span>
                    <button
                      onClick={() => handleCopyCommand(item.cmd, `cmd-${idx}`)}
                      className="text-slate-500 hover:text-cyan-400 transition-colors cursor-pointer"
                      title="Copy command"
                    >
                      {copiedCmd === `cmd-${idx}` ? (
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                  <div className="text-[10px] text-slate-400 truncate bg-black/40 p-1.5 rounded border border-slate-800/80 select-all" title={item.cmd}>
                    {item.cmd}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Action Footer */}
          <div className="flex items-center justify-end gap-3 pt-3 border-t border-slate-800/80">
            <button
              id="btn-copy-feed-content"
              onClick={handleCopyContent}
              disabled={loading}
              className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-cyan-300 text-xs font-mono font-bold flex items-center gap-2 cursor-pointer transition-colors"
            >
              {copied ? (
                <>
                  <Check className="w-4 h-4 text-emerald-400" />
                  <span>Copied to Clipboard!</span>
                </>
              ) : (
                <>
                  <Copy className="w-4 h-4" />
                  <span>Copy Feed</span>
                </>
              )}
            </button>

            <button
              id="btn-download-feed-file"
              onClick={handleDownload}
              disabled={loading}
              className="px-5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-mono font-bold flex items-center gap-2 cursor-pointer shadow-lg shadow-cyan-950/50 transition-all"
            >
              <Download className="w-4 h-4" />
              <span>Download File (. {currentCfg.ext})</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
