import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { Copy, Check, Zap, Shield, Key, Package, FileCode, Database, Download, RefreshCw, X, ExternalLink } from 'lucide-react';
import { useTelemetryContext } from '../../context/TelemetryContext';

export interface ExportReportModalProps {
  isOpen: boolean;
  onClose: () => void;
  sampleName?: string;
  taskId?: string;
  sessionId?: string;
}

interface SoarDeliveryReceipt {
  success: boolean;
  msg: string;
  target: string;
  endpoint: string;
  statusCode?: number;
  elapsedMs?: number;
  payloadSize?: number;
  deliveredAt?: string;
  eventsCount?: number;
  preview?: string;
}

const SOAR_PRESETS: Record<
  string,
  { label: string; endpoint: string; index: string; authLabel: string; placeholder: string }
> = {
  elasticsearch: {
    label: 'Elasticsearch',
    endpoint: 'http://127.0.0.1:9200',
    index: 'openware-events',
    authLabel: 'API Key (ApiKey <base64>)',
    placeholder: 'V2ViS2V5... or user:pass',
  },
  splunk: {
    label: 'Splunk HEC',
    endpoint: 'https://splunk.enterprise.local:8088/services/collector/event',
    index: 'openware-sandbox',
    authLabel: 'Splunk HEC Token',
    placeholder: '11111111-2222-3333-4444-555555555555',
  },
  sentinel: {
    label: 'Microsoft Sentinel',
    endpoint: 'https://<workspace-id>.ods.opinsights.azure.com/api/logs?api-version=2016-04-01',
    index: 'OpenWareDetonation',
    authLabel: 'Workspace SharedKey / Bearer Token',
    placeholder: 'Azure SharedKey or OAuth2 bearer token',
  },
  cortex: {
    label: 'Cortex XSOAR',
    endpoint: 'https://cortex.enterprise.local/incident',
    index: 'Malware Analysis',
    authLabel: 'Cortex API Key',
    placeholder: 'eyJhbGciOiJIUzI1NiIsInR5cCI6...',
  },
  thehive: {
    label: 'TheHive',
    endpoint: 'https://thehive.enterprise.local:9000/api/v1/alert',
    index: 'alerts',
    authLabel: 'TheHive API Key',
    placeholder: 'Bearer token or API key',
  },
  wazuh: {
    label: 'Wazuh',
    endpoint: 'https://wazuh-manager.enterprise.local:55000',
    index: 'wazuh-alerts',
    authLabel: 'JWT Token / API Key',
    placeholder: 'Bearer JWT token',
  },
  webhook: {
    label: 'Signed Webhook',
    endpoint: 'https://webhook.site/openware-sink',
    index: 'webhook',
    authLabel: 'Webhook HMAC Secret',
    placeholder: 'Secret string for sha256 HMAC',
  },
};

export const ExportReportModal: React.FC<ExportReportModalProps> = ({
  isOpen,
  onClose,
  sampleName,
  taskId,
  sessionId,
}) => {
  const { session, showToast } = useTelemetryContext();
  const querySession = typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('session') : null;
  const activeSessionId = sessionId || (session?.id && session.id !== 'standby' ? session.id : null) || taskId || querySession || 'standby';
  const activeSampleName = sampleName || session?.sample?.name || 'sample.bin';
  const baseName = activeSampleName.replace(/\.[^/.]+$/, '').replace(/[^a-zA-Z0-9_-]/g, '_') || 'sample';

  const [activeTab, setActiveTab] = useState<'exports' | 'soar'>('exports');
  const [exportingKey, setExportingKey] = useState<string | null>(null);

  // SOAR Forwarding state
  const [soarTarget, setSoarTarget] = useState<string>('elasticsearch');
  const [soarEndpoint, setSoarEndpoint] = useState<string>(SOAR_PRESETS.elasticsearch.endpoint);
  const [soarApiKey, setSoarApiKey] = useState<string>('');
  const [soarSecret, setSoarSecret] = useState<string>('');
  const [soarIndex, setSoarIndex] = useState<string>(SOAR_PRESETS.elasticsearch.index);
  const [soarLoading, setSoarLoading] = useState<boolean>(false);
  const [soarStatus, setSoarStatus] = useState<SoarDeliveryReceipt | null>(null);
  const [copiedPreview, setCopiedPreview] = useState<boolean>(false);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    if (isOpen) {
      window.addEventListener('keydown', handleKeyDown);
    }
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const triggerDownload = (url: string, filename?: string) => {
    const link = document.createElement('a');
    link.href = url;
    if (filename) link.download = filename;
    link.target = '_blank';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const handleExport = (key: string, label: string, action: () => void | Promise<void>) => {
    setExportingKey(key);
    showToast(`Preparing ${label}...`, 'info');
    Promise.resolve()
      .then(() => action())
      .then(() => {
        setTimeout(() => {
          setExportingKey(null);
          showToast(`✓ ${label} exported successfully`, 'success');
        }, 450);
      })
      .catch((err) => {
        console.warn(`Export error for ${label}:`, err);
        setExportingKey(null);
        showToast(`✗ Failed to export ${label}${err?.message ? `: ${err.message}` : ''}`, 'error');
      });
  };

  const downloadPdfDossier = async () => {
    const pdfUrl = `/api/v1/sessions/${activeSessionId}/report.pdf`;
    const resp = await fetch(pdfUrl);
    if (resp.ok) {
      const blob = await resp.blob();
      const blobUrl = URL.createObjectURL(blob);
      triggerDownload(blobUrl, `OpenWare_Dossier_${activeSessionId}.pdf`);
      setTimeout(() => URL.revokeObjectURL(blobUrl), 10000);
      return;
    }

    const htmlUrl = `/api/v1/sessions/${activeSessionId}/report.html`;
    const htmlResp = await fetch(htmlUrl);
    if (!htmlResp.ok) {
      throw new Error(`HTTP ${resp.status} (fallback HTTP ${htmlResp.status})`);
    }
    const htmlText = await htmlResp.text();
    const printWin = window.open('', '_blank');
    if (!printWin) {
      throw new Error('Popup blocked when opening printable HTML fallback');
    }
    printWin.document.open();
    printWin.document.write(htmlText);
    printWin.document.close();
    printWin.focus();
    setTimeout(() => printWin.print(), 250);
  };

  const applySoarPreset = (targetKey: string) => {
    setSoarTarget(targetKey);
    const preset = SOAR_PRESETS[targetKey];
    if (preset) {
      setSoarEndpoint(preset.endpoint);
      setSoarIndex(preset.index);
    }
    setSoarStatus(null);
  };

  const executeSoarForward = async (dryRun: boolean) => {
    setSoarLoading(true);
    setSoarStatus(null);
    try {
      const resp = await fetch(`/api/v1/sessions/${activeSessionId}/forward`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: soarTarget,
          config: {
            endpoint: soarEndpoint,
            api_key: soarApiKey,
            secret: soarSecret,
            index_name: soarIndex,
          },
          dry_run: dryRun,
        }),
      });
      const data = await resp.json();
      if (resp.ok && data.success) {
        setSoarStatus({
          success: true,
          msg: dryRun
            ? `✓ Dry run passed: ${data.events_count || 0} events normalized (${data.payload_size_bytes || 0} bytes)`
            : `✓ Telemetry successfully dispatched to ${soarTarget.toUpperCase()}`,
          target: soarTarget,
          endpoint: data.endpoint || soarEndpoint,
          statusCode: data.status_code || (dryRun ? 200 : resp.status),
          elapsedMs: data.elapsed_ms,
          payloadSize: data.payload_size_bytes,
          deliveredAt: data.delivered_at,
          eventsCount: data.events_count,
          preview: data.preview,
        });
      } else {
        setSoarStatus({
          success: false,
          msg: `✗ Delivery failed: ${data.detail || data.error || 'Server rejected payload'}`,
          target: soarTarget,
          endpoint: soarEndpoint,
          statusCode: data.status_code || resp.status,
          elapsedMs: data.elapsed_ms,
          payloadSize: data.payload_size_bytes,
          deliveredAt: data.delivered_at,
          preview: data.preview,
        });
      }
    } catch (err: any) {
      setSoarStatus({
        success: false,
        msg: `✗ Connection error: ${err.message}`,
        target: soarTarget,
        endpoint: soarEndpoint,
      });
    } finally {
      setSoarLoading(false);
    }
  };

  const copySoarPreview = () => {
    if (!soarStatus?.preview) return;
    navigator.clipboard.writeText(soarStatus.preview);
    setCopiedPreview(true);
    showToast('SOAR payload preview copied to clipboard', 'info');
    setTimeout(() => setCopiedPreview(false), 2000);
  };

  const currentPreset = SOAR_PRESETS[soarTarget] || SOAR_PRESETS.elasticsearch;

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="export-modal-title"
      className="fixed inset-0 bg-black/80 backdrop-blur-md flex items-center justify-center z-[1000] p-4 select-none animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="relative w-full max-w-[880px] bg-[#030712] border border-cyan-500/30 rounded-2xl shadow-2xl shadow-cyan-950/30 flex flex-col overflow-hidden font-sans text-slate-200 animate-in zoom-in-95 duration-150"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header Bar */}
        <div className="bg-[#05111d] border-b border-[#143554] flex items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 shadow-sm">
              <Package className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span id="export-modal-title" className="text-sm font-bold text-white tracking-wide">
                  Export Intelligence &amp; SOAR Integration
                </span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-500/10 text-cyan-400 border border-cyan-500/25 uppercase">
                  Forensic Artifacts
                </span>
              </div>
              <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                Session #{activeSessionId} · {activeSampleName}
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-white/10 text-slate-400 hover:text-white transition-colors cursor-pointer"
            aria-label="Close"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Tab Selection */}
        <div className="flex border-b border-[#143554] bg-[#081525] px-5 text-xs">
          <button
            id="tab-export-files"
            onClick={() => setActiveTab('exports')}
            className={`py-2 px-3 font-semibold border-b-2 transition-colors cursor-pointer ${
              activeTab === 'exports'
                ? 'border-[#00b4d8] text-[#00b4d8]'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            📦 File &amp; Schema Exports
          </button>
          <button
            id="tab-export-soar"
            onClick={() => setActiveTab('soar')}
            className={`py-2 px-3 font-semibold border-b-2 transition-colors cursor-pointer ${
              activeTab === 'soar'
                ? 'border-[#00b4d8] text-[#00b4d8]'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            ⚡ Outbound SIEM &amp; SOAR Dispatch
          </button>
        </div>

        {/* Content Body */}
        {activeTab === 'exports' ? (
          <div className="grid grid-cols-2 gap-3 p-5 max-h-[540px] overflow-y-auto font-sans">
            {/* Signed Case Bundle */}
            <div className="col-span-2 bg-[#0c2b4a] border border-[#0284c7] rounded-md p-3 flex items-center justify-between shadow-sm">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-cyan-400">🛡️</span> Verifiable Signed Case Bundle (.openware)
                </div>
                <div className="text-[11px] text-[#93c5fd] leading-tight">
                  Cryptographically signed portable archive with SHA-256 manifest. Preserves report, Parquet columnar telemetry, PCAP, keyframes, TLS master keys, carved memory dumps, and notes with 100% round-trip fidelity.
                </div>
              </div>
              <button
                id="btn-export-bundle"
                disabled={exportingKey !== null}
                onClick={() =>
                  handleExport('bundle', 'Signed Case Bundle', () => {
                    triggerDownload(`/api/v1/sessions/${activeSessionId}/export/bundle`, `${activeSessionId}.openware`);
                  })
                }
                className="bg-[#0284c7] hover:bg-[#0369a1] text-white font-bold text-[11px] px-3.5 py-1.5 rounded cursor-pointer transition-colors disabled:opacity-50 shrink-0 ml-4 shadow-sm"
              >
                {exportingKey === 'bundle' ? '⏳ Packing...' : '⬇ Export .openware'}
              </button>
            </div>

            {/* TLS Master Secrets (sslkeylog.txt) */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-amber-400">🔑</span> TLS Master Secrets (sslkeylog.txt)
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  Wireshark SSLKEYLOGFILE master secrets log (CLIENT_RANDOM). Import in Wireshark: Edit &rarr; Preferences &rarr; Protocols &rarr; TLS &rarr; (Pre)-Master-Secret log filename.
                </div>
              </div>
              <button
                id="btn-export-sslkeys"
                disabled={exportingKey !== null}
                onClick={() =>
                  handleExport('sslkeys', 'TLS Master Secrets', () => {
                    triggerDownload(`/api/v1/sessions/${activeSessionId}/sslkeys`, `${activeSessionId}_sslkeylog.txt`);
                  })
                }
                className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
              >
                ⬇ Download TLS Keys
              </button>
            </div>

            {/* Auto-Synthesized Detection Rules */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-cyan-400">⚡</span> Auto-Synthesized Rules (rules.zip)
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  Automated Sigma YAML rules, YARA memory signatures, and Suricata network IDS rules with false-positive benchmarking and MITRE technique mappings.
                </div>
              </div>
              <button
                id="btn-export-rules-zip"
                disabled={exportingKey !== null}
                onClick={() =>
                  handleExport('rules_zip', 'Detection Rules Archive', () => {
                    triggerDownload(`/api/v1/sessions/${activeSessionId}/export/rules.zip`, `${activeSessionId}_detection_rules.zip`);
                  })
                }
                className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
              >
                ⬇ Download Rules (ZIP)
              </button>
            </div>

            {/* Defanged Artifacts & Memory Dumps */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-emerald-400">📦</span> Defanged Artifacts &amp; Memory (ZIP)
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  Carved secondary payloads, dropped files (.malware extension), and dumped process memory chunks with internal SHA-256 provenance manifest.
                </div>
              </div>
              <button
                id="btn-export-artifacts-zip"
                disabled={exportingKey !== null}
                onClick={() =>
                  handleExport('artifacts_zip', 'Defanged Artifacts', () => {
                    triggerDownload(`/api/v1/sessions/${activeSessionId}/export/artifacts.zip`, `${activeSessionId}_defanged_artifacts.zip`);
                  })
                }
                className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
              >
                ⬇ Download Artifacts (ZIP)
              </button>
            </div>

            {/* OASIS STIX 2.1 */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-[#9b59b6]">🎯</span> OASIS STIX 2.1 Bundle
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  Full STIX bundle including malware, indicator, attack-pattern, observable objects, and relationship graphs.
                </div>
              </div>
              <button
                id="btn-export-stix"
                disabled={exportingKey !== null}
                onClick={() =>
                  handleExport('stix', 'STIX 2.1 Bundle', () => {
                    triggerDownload(`/api/v1/sessions/${activeSessionId}/export/stix`, `${baseName}_stix2.1.json`);
                  })
                }
                className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
              >
                ⬇ Download STIX 2.1
              </button>
            </div>

            {/* MISP 2.4 */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-emerald-400">🛡️</span> MISP 2.4 Event JSON
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  Malware Information Sharing Platform format with IOC attributes and MITRE ATT&amp;CK galaxy tagging.
                </div>
              </div>
              <button
                id="btn-export-misp"
                disabled={exportingKey !== null}
                onClick={() =>
                  handleExport('misp', 'MISP 2.4 Event', () => {
                    triggerDownload(`/api/v1/sessions/${activeSessionId}/export/misp`, `${baseName}_misp2.4.json`);
                  })
                }
                className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
              >
                ⬇ Download MISP
              </button>
            </div>

            {/* OpenIOC 1.1 */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-purple-400">📄</span> Mandiant OpenIOC 1.1 XML
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  XML indicator document formatted with FileItem, PortItem, Network, and DnsEntryItem indicators.
                </div>
              </div>
              <button
                id="btn-export-openioc"
                disabled={exportingKey !== null}
                onClick={() =>
                  handleExport('openioc', 'OpenIOC 1.1 XML', () => {
                    triggerDownload(`/api/v1/sessions/${activeSessionId}/export/openioc`, `${baseName}_openioc.xml`);
                  })
                }
                className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
              >
                ⬇ Download OpenIOC
              </button>
            </div>

            {/* Executive PDF */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-[#e74c3c]">📕</span> Executive Summary (PDF)
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  ReportLab/Chromium compiled PDF dossier with Section 5 analyst annotations and provenance breakdown.
                </div>
              </div>
              <button
                id="btn-export-pdf"
                disabled={exportingKey !== null}
                onClick={() => handleExport('pdf', 'Executive PDF Dossier', downloadPdfDossier)}
                className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
              >
                {exportingKey === 'pdf' ? '⏳ Preparing...' : '⬇ Download PDF Dossier'}
              </button>
            </div>

            {/* PCAP */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-[#00b4d8]">🦈</span> Raw PCAP Capture
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  Full Layer 2–7 raw packet capture including network traffic, DNS requests, and Suricata IDS alerts.
                </div>
              </div>
              <button
                id="btn-export-pcap"
                disabled={exportingKey !== null}
                onClick={() =>
                  handleExport('pcap', 'Wireshark PCAP', () => {
                    triggerDownload(`/api/v1/sessions/${activeSessionId}/pcap`, `Network_Capture_${baseName}.pcap`);
                  })
                }
                className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
              >
                ⬇ Download PCAP
              </button>
            </div>

            {/* Standalone HTML Dossier */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-[#00b4d8]">🌐</span> Standalone HTML Dossier
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  Self-contained, air-gapped HTML forensic report suitable for offline sharing and browser inspection.
                </div>
              </div>
              <button
                id="btn-export-html"
                disabled={exportingKey !== null}
                onClick={() =>
                  handleExport('html', 'HTML Dossier', () => {
                    triggerDownload(`/api/v1/sessions/${activeSessionId}/report.html?download=true`, `OpenWare_Dossier_${baseName}.html`);
                  })
                }
                className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
              >
                ⬇ Download HTML
              </button>
            </div>

            {/* OCSF Schema */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-cyan-400">🌐</span> OCSF v1.1.0 Normalization
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  Open Cybersecurity Schema Framework standard for process, file, network, and security findings.
                </div>
              </div>
              <div className="flex gap-2">
                <button
                  id="btn-export-ocsf-json"
                  disabled={exportingKey !== null}
                  onClick={() =>
                    handleExport('ocsf_json', 'OCSF JSON', () => {
                      triggerDownload(`/api/v1/sessions/${activeSessionId}/export/ocsf?format=json`, `${baseName}_ocsf.json`);
                    })
                  }
                  className="bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
                >
                  JSON
                </button>
                <button
                  id="btn-export-ocsf-ndjson"
                  disabled={exportingKey !== null}
                  onClick={() =>
                    handleExport('ocsf_ndjson', 'OCSF NDJSON', () => {
                      triggerDownload(`/api/v1/sessions/${activeSessionId}/export/ocsf?format=ndjson`, `${baseName}_ocsf.ndjson`);
                    })
                  }
                  className="bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
                >
                  NDJSON
                </button>
              </div>
            </div>

            {/* ECS Schema */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-amber-400">⚡</span> Elastic Common Schema (ECS v8.x)
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  Elasticsearch &amp; Logstash normalized fields for process, socket, DNS, file, and threat categories.
                </div>
              </div>
              <div className="flex gap-2">
                <button
                  id="btn-export-ecs-json"
                  disabled={exportingKey !== null}
                  onClick={() =>
                    handleExport('ecs_json', 'ECS JSON', () => {
                      triggerDownload(`/api/v1/sessions/${activeSessionId}/export/ecs?format=json`, `${baseName}_ecs.json`);
                    })
                  }
                  className="bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
                >
                  JSON
                </button>
                <button
                  id="btn-export-ecs-ndjson"
                  disabled={exportingKey !== null}
                  onClick={() =>
                    handleExport('ecs_ndjson', 'ECS NDJSON', () => {
                      triggerDownload(`/api/v1/sessions/${activeSessionId}/export/ecs?format=ndjson`, `${baseName}_ecs.ndjson`);
                    })
                  }
                  className="bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
                >
                  NDJSON
                </button>
              </div>
            </div>
          </div>
        ) : (
          /* SOAR & SIEM Forwarding Panel */
          <div className="p-5 flex flex-col gap-4 font-sans text-xs max-h-[540px] overflow-y-auto">
            {/* Target Presets Bar */}
            <div className="bg-[#081525] border border-[#143554] rounded-md p-3">
              <div className="text-[11px] font-bold text-slate-300 font-mono mb-2 flex items-center gap-1.5">
                <Zap className="w-3.5 h-3.5 text-amber-400" />
                <span>SIEM &amp; SOAR DISPATCH PRESETS</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {Object.entries(SOAR_PRESETS).map(([key, p]) => (
                  <button
                    key={key}
                    id={`soar-preset-${key}`}
                    type="button"
                    onClick={() => applySoarPreset(key)}
                    className={`px-2.5 py-1 rounded text-xs font-mono font-medium transition cursor-pointer border ${
                      soarTarget === key
                        ? 'bg-cyan-500/25 border-cyan-400 text-cyan-200 shadow-sm'
                        : 'bg-[#0f2742] border-[#1d4670] text-slate-300 hover:bg-[#153454] hover:text-white'
                    }`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-4 flex flex-col gap-3 font-mono">
              <div className="flex items-center justify-between">
                <span className="font-bold text-white text-sm flex items-center gap-2">
                  <span className="text-cyan-400 font-mono text-base">&bull;</span>
                  {currentPreset.label} Forwarding Configuration
                </span>
                <span className="text-cyan-400 font-mono text-[11px]">ECS / STIX / Azure Schemas</span>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1 font-mono text-[11px]">Target SIEM/SOAR</label>
                  <select
                    id="soar-target-select"
                    value={soarTarget}
                    onChange={(e) => applySoarPreset(e.target.value)}
                    className="w-full bg-[#081525] border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono text-xs focus:outline-none focus:border-cyan-500"
                  >
                    <option value="elasticsearch">Elasticsearch (_bulk NDJSON)</option>
                    <option value="splunk">Splunk HEC (HTTP Event Collector)</option>
                    <option value="sentinel">Microsoft Sentinel (Azure Log Analytics)</option>
                    <option value="cortex">Palo Alto Cortex XSOAR (/incident)</option>
                    <option value="thehive">TheHive / Cortex (/api/v1/alert)</option>
                    <option value="wazuh">Wazuh Manager Alerts API</option>
                    <option value="webhook">Signed HTTPS Webhook (HMAC-SHA256)</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-400 mb-1 font-mono text-[11px]">Endpoint URL</label>
                  <input
                    id="soar-endpoint-input"
                    type="text"
                    value={soarEndpoint}
                    onChange={(e) => setSoarEndpoint(e.target.value)}
                    placeholder="https://siem.enterprise.local"
                    className="w-full bg-[#081525] border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono text-xs focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div>
                  <label className="block text-slate-400 mb-1 font-mono text-[11px] truncate">
                    {currentPreset.authLabel}
                  </label>
                  <input
                    id="soar-apikey-input"
                    type="password"
                    value={soarApiKey}
                    onChange={(e) => setSoarApiKey(e.target.value)}
                    placeholder={currentPreset.placeholder}
                    className="w-full bg-[#081525] border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono text-xs focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div>
                  <label className="block text-slate-400 mb-1 font-mono text-[11px]">
                    {soarTarget === 'webhook'
                      ? 'Webhook Secret (HMAC)'
                      : soarTarget === 'sentinel'
                      ? 'Log-Type Custom Table'
                      : soarTarget === 'cortex'
                      ? 'Incident Category / Type'
                      : 'Index / Channel Name'}
                  </label>
                  <input
                    id="soar-index-input"
                    type="text"
                    value={soarTarget === 'webhook' ? soarSecret : soarIndex}
                    onChange={(e) => (soarTarget === 'webhook' ? setSoarSecret(e.target.value) : setSoarIndex(e.target.value))}
                    placeholder={soarTarget === 'webhook' ? 'HMAC secret' : 'openware-events'}
                    className="w-full bg-[#081525] border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono text-xs focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-slate-800">
                <button
                  id="btn-soar-dry-run"
                  disabled={soarLoading}
                  onClick={() => executeSoarForward(true)}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-semibold cursor-pointer transition-colors disabled:opacity-50 text-xs flex items-center gap-1.5"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${soarLoading ? 'animate-spin' : ''}`} />
                  <span>{soarLoading ? 'Validating...' : '🧪 Test Connection (Dry Run)'}</span>
                </button>
                <button
                  id="btn-soar-dispatch"
                  disabled={soarLoading}
                  onClick={() => executeSoarForward(false)}
                  className="px-3.5 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-bold cursor-pointer transition-colors disabled:opacity-50 shadow-sm text-xs flex items-center gap-1.5"
                >
                  <Zap className="w-3.5 h-3.5 text-amber-300" />
                  <span>{soarLoading ? 'Forwarding...' : '🚀 Dispatch to SIEM'}</span>
                </button>
              </div>

              {soarStatus && (
                <div
                  id="soar-status-receipt"
                  className={`p-3.5 rounded border text-xs font-mono mt-2 transition-all ${
                    soarStatus.success
                      ? 'bg-emerald-950/40 border-emerald-800/80 text-emerald-200'
                      : 'bg-rose-950/40 border-rose-800/80 text-rose-200'
                  }`}
                >
                  <div className="flex items-center justify-between font-bold mb-2 pb-1.5 border-b border-white/10">
                    <div className="flex items-center gap-2">
                      <span className="text-base">{soarStatus.success ? '✓' : '✗'}</span>
                      <span>{soarStatus.msg}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      {soarStatus.statusCode && (
                        <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                          soarStatus.statusCode < 300
                            ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                            : 'bg-rose-500/20 text-rose-300 border border-rose-500/40'
                        }`}>
                          HTTP {soarStatus.statusCode}
                        </span>
                      )}
                      {soarStatus.elapsedMs !== undefined && (
                        <span className="px-2 py-0.5 rounded bg-cyan-950/60 border border-cyan-800/60 text-cyan-300 text-[10px] font-mono">
                          {soarStatus.elapsedMs} ms
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Metadata telemetry tags */}
                  <div className="flex items-center gap-3 text-[10px] text-slate-300 font-mono mb-2">
                    <span>Target: <strong className="text-white">{soarStatus.target.toUpperCase()}</strong></span>
                    {soarStatus.payloadSize !== undefined && (
                      <span>Payload: <strong className="text-white">{soarStatus.payloadSize} B</strong></span>
                    )}
                    {soarStatus.deliveredAt && (
                      <span className="truncate">Timestamp: <span className="text-slate-400">{soarStatus.deliveredAt}</span></span>
                    )}
                  </div>

                  {soarStatus.preview && (
                    <div className="relative mt-2">
                      <div className="flex items-center justify-between text-[10px] text-slate-400 mb-1">
                        <span>Payload Preview (First 1,000 bytes):</span>
                        <button
                          id="btn-copy-soar-preview"
                          onClick={copySoarPreview}
                          className="flex items-center gap-1 text-cyan-400 hover:text-cyan-300 transition cursor-pointer"
                        >
                          {copiedPreview ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                          <span>{copiedPreview ? 'Copied' : 'Copy Payload'}</span>
                        </button>
                      </div>
                      <pre
                        id="soar-preview-block"
                        className="text-[10px] bg-black/70 p-2.5 rounded border border-slate-800/80 overflow-x-auto text-emerald-300 font-mono max-h-40 leading-relaxed select-all"
                      >
                        {soarStatus.preview}
                      </pre>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {/* Footer */}
        <div className="border-t border-slate-800/80 bg-slate-950/70 px-6 py-4 flex items-center justify-between font-mono gap-3 shrink-0">
          <span className="text-[11px] text-slate-500">
            OpenWare Enterprise v2.5 · OASIS STIX 2.1 · MISP 2.4 · OpenIOC · Microsoft Sentinel · Cortex XSOAR
          </span>
          <button
            onClick={onClose}
            className="px-4 py-1.5 rounded-lg bg-[#143554] hover:bg-[#1b4975] text-white text-xs font-semibold cursor-pointer transition-colors"
          >
            Close
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
};
