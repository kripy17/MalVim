import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { useTelemetryContext } from '../../context/TelemetryContext';

export interface ExportReportModalProps {
  isOpen: boolean;
  onClose: () => void;
  sampleName?: string;
  taskId?: string;
  sessionId?: string;
}

export const ExportReportModal: React.FC<ExportReportModalProps> = ({
  isOpen,
  onClose,
  sampleName,
  taskId,
  sessionId,
}) => {
  const { session } = useTelemetryContext();
  const querySession = typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('session') : null;
  const activeSessionId = sessionId || (session?.id && session.id !== 'standby' ? session.id : null) || taskId || querySession || 'standby';
  const activeSampleName = sampleName || session?.sample?.name || 'sample.bin';
  const baseName = activeSampleName.replace(/\.[^/.]+$/, '').replace(/[^a-zA-Z0-9_-]/g, '_') || 'sample';

  const [activeTab, setActiveTab] = useState<'exports' | 'soar'>('exports');
  const [exportingKey, setExportingKey] = useState<string | null>(null);
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const [toastIsError, setToastIsError] = useState(false);

  // SOAR Forwarding state
  const [soarTarget, setSoarTarget] = useState<string>('elasticsearch');
  const [soarEndpoint, setSoarEndpoint] = useState<string>('http://127.0.0.1:9200');
  const [soarApiKey, setSoarApiKey] = useState<string>('');
  const [soarSecret, setSoarSecret] = useState<string>('');
  const [soarIndex, setSoarIndex] = useState<string>('openware-events');
  const [soarLoading, setSoarLoading] = useState<boolean>(false);
  const [soarStatus, setSoarStatus] = useState<{ success: boolean; msg: string; preview?: string } | null>(null);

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
    setToastIsError(false);
    setToastMsg(`Preparing ${label}...`);
    Promise.resolve()
      .then(() => action())
      .then(() => {
        setTimeout(() => {
          setExportingKey(null);
          setToastIsError(false);
          setToastMsg(`✓ ${label} exported successfully`);
          setTimeout(() => setToastMsg(null), 3500);
        }, 450);
      })
      .catch((err) => {
        console.warn(`Export error for ${label}:`, err);
        setExportingKey(null);
        setToastIsError(true);
        setToastMsg(`✗ Failed to export ${label}${err?.message ? `: ${err.message}` : ''}`);
        setTimeout(() => setToastMsg(null), 4500);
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
          preview: data.preview,
        });
      } else {
        setSoarStatus({
          success: false,
          msg: `✗ Delivery failed: ${data.detail || data.error || 'Server rejected payload'}`,
        });
      }
    } catch (err: any) {
      setSoarStatus({
        success: false,
        msg: `✗ Connection error: ${err.message}`,
      });
    } finally {
      setSoarLoading(false);
    }
  };

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="export-modal-title"
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-sm flex items-center justify-center z-[1000] p-4 select-none animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="relative w-full max-w-[820px] bg-[#091a2b] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden font-mono"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header Bar */}
        <div className="h-12 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-5 text-sm font-bold text-white">
          <div className="flex items-center gap-2">
            <span className="text-[#00b4d8] text-base">📑</span>
            <span id="export-modal-title">Export Intelligence &amp; SOAR Integration</span>
            <span className="text-xs text-[#799ab8] font-normal ml-2">
              Task #{activeSessionId} · {activeSampleName}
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

        {/* Tab Selection */}
        <div className="flex border-b border-[#143554] bg-[#081525] px-5 text-xs">
          <button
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
          <div className="grid grid-cols-2 gap-3 p-5 max-h-[500px] overflow-y-auto font-sans">
            {/* Signed Case Bundle */}
            <div className="col-span-2 bg-[#0c2b4a] border border-[#0284c7] rounded-md p-3 flex items-center justify-between">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-cyan-400">🛡️</span> Verifiable Signed Case Bundle (.openware)
                </div>
                <div className="text-[11px] text-[#93c5fd]">
                  Cryptographically signed portable archive with SHA-256 manifest. Contains report, Parquet columnar telemetry, PCAP, keyframes, and notes with 100% round-trip fidelity.
                </div>
              </div>
              <button
                disabled={exportingKey !== null}
                onClick={() =>
                  handleExport('bundle', 'Signed Case Bundle', () => {
                    triggerDownload(`/api/v1/sessions/${activeSessionId}/export/bundle`, `${activeSessionId}.openware`);
                  })
                }
                className="bg-[#0284c7] hover:bg-[#0369a1] text-white font-bold text-[11px] px-3 py-1.5 rounded cursor-pointer transition-colors disabled:opacity-50 shrink-0 ml-4 shadow-sm"
              >
                {exportingKey === 'bundle' ? '⏳ Packing...' : '⬇ Export .openware'}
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
                  Elasticsearch &amp; Logstash normalized fields for process, socket, dns, file, and threat categories.
                </div>
              </div>
              <div className="flex gap-2">
                <button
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

            {/* MISP 2.4 */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-emerald-400">🛡️</span> MISP 2.4 Event JSON
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  Malware Information Sharing Platform format with IOC attributes and MITRE galaxy tagging.
                </div>
              </div>
              <button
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
                  XML indicator document formatted with FileItem, PortItem, and DnsEntryItem indicators.
                </div>
              </div>
              <button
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
                disabled={exportingKey !== null}
                onClick={() => handleExport('pdf', 'Executive PDF Dossier', downloadPdfDossier)}
                className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
              >
                {exportingKey === 'pdf' ? '⏳ Preparing...' : '⬇ Download PDF Dossier'}
              </button>
            </div>

            {/* STIX 2.1 */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-[#9b59b6]">🎯</span> OASIS STIX 2.1 Bundle
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  Full STIX bundle including malware, indicator, attack-pattern, and relationship graphs.
                </div>
              </div>
              <button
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

            {/* PCAP */}
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-3 flex flex-col justify-between hover:border-[#00b4d8] transition-colors">
              <div>
                <div className="text-[13px] font-bold text-white flex items-center gap-2 mb-1">
                  <span className="text-[#00b4d8]">🦈</span> Raw PCAP Capture
                </div>
                <div className="text-[11px] text-[#799ab8] leading-tight mb-3">
                  Full Layer 2–7 raw packet capture including network traffic, DNS requests, and IDS alert tags.
                </div>
              </div>
              <button
                disabled={exportingKey !== null}
                onClick={() =>
                  handleExport('pcap', 'Wireshark PCAP', () => {
                    triggerDownload(`/api/v1/sessions/${activeSessionId}/capture.pcap`, `Network_Capture_${baseName}.pcap`);
                  })
                }
                className="self-start bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-[11px] font-semibold px-2.5 py-1 rounded cursor-pointer transition-colors disabled:opacity-50"
              >
                ⬇ Download PCAP
              </button>
            </div>

            {/* HTML Dossier */}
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
          </div>
        ) : (
          /* SOAR & SIEM Forwarding Panel */
          <div className="p-5 flex flex-col gap-4 font-sans text-xs">
            <div className="bg-[#0d2238] border border-[#143554] rounded-md p-4 flex flex-col gap-3">
              <div className="flex items-center justify-between">
                <span className="font-bold text-white text-sm">Forward Telemetry Stream</span>
                <span className="text-cyan-400 font-mono text-[11px]">ECS v8.x Pipeline</span>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1 font-mono text-[11px]">Target SIEM/SOAR</label>
                  <select
                    value={soarTarget}
                    onChange={(e) => setSoarTarget(e.target.value)}
                    className="w-full bg-[#081525] border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono text-xs focus:outline-none focus:border-cyan-500"
                  >
                    <option value="elasticsearch">Elasticsearch / OpenSearch (_bulk)</option>
                    <option value="splunk">Splunk HEC (HTTP Event Collector)</option>
                    <option value="wazuh">Wazuh Manager Alerts API</option>
                    <option value="thehive">TheHive / Cortex Alert API</option>
                    <option value="webhook">Custom HTTPS Webhook (HMAC-SHA256)</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-400 mb-1 font-mono text-[11px]">Endpoint URL</label>
                  <input
                    type="text"
                    value={soarEndpoint}
                    onChange={(e) => setSoarEndpoint(e.target.value)}
                    placeholder="https://siem.enterprise.local:9200"
                    className="w-full bg-[#081525] border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono text-xs focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div>
                  <label className="block text-slate-400 mb-1 font-mono text-[11px]">API Key / Token / HEC Token</label>
                  <input
                    type="password"
                    value={soarApiKey}
                    onChange={(e) => setSoarApiKey(e.target.value)}
                    placeholder="Optional bearer token or key"
                    className="w-full bg-[#081525] border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono text-xs focus:outline-none focus:border-cyan-500"
                  />
                </div>

                <div>
                  <label className="block text-slate-400 mb-1 font-mono text-[11px]">
                    {soarTarget === 'webhook' ? 'Webhook Secret (HMAC)' : 'Index Name'}
                  </label>
                  <input
                    type="text"
                    value={soarTarget === 'webhook' ? soarSecret : soarIndex}
                    onChange={(e) => (soarTarget === 'webhook' ? setSoarSecret(e.target.value) : setSoarIndex(e.target.value))}
                    placeholder={soarTarget === 'webhook' ? 'Secret for X-OpenWare-Signature' : 'openware-events'}
                    className="w-full bg-[#081525] border border-slate-700 rounded px-2.5 py-1.5 text-white font-mono text-xs focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2 border-t border-slate-800">
                <button
                  disabled={soarLoading}
                  onClick={() => executeSoarForward(true)}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-semibold cursor-pointer transition-colors disabled:opacity-50"
                >
                  {soarLoading ? 'Validating...' : '🧪 Test Connection (Dry Run)'}
                </button>
                <button
                  disabled={soarLoading}
                  onClick={() => executeSoarForward(false)}
                  className="px-3.5 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-bold cursor-pointer transition-colors disabled:opacity-50 shadow-sm"
                >
                  {soarLoading ? 'Forwarding...' : '🚀 Dispatch to SIEM'}
                </button>
              </div>

              {soarStatus && (
                <div
                  className={`p-3 rounded border text-xs font-mono mt-2 ${
                    soarStatus.success
                      ? 'bg-emerald-950/40 border-emerald-800 text-emerald-200'
                      : 'bg-rose-950/40 border-rose-800 text-rose-200'
                  }`}
                >
                  <div className="font-semibold mb-1">{soarStatus.msg}</div>
                  {soarStatus.preview && (
                    <pre className="text-[10px] bg-black/40 p-2 rounded overflow-x-auto text-slate-300">
                      {soarStatus.preview}
                    </pre>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {/* Footer */}
        <div className="h-12 bg-[#071524] border-t border-[#143554] flex items-center justify-between px-5 font-mono gap-3">
          {toastMsg ? (
            <div
              className={`text-xs font-bold px-2.5 py-1 rounded flex items-center gap-2 ${
                toastIsError
                  ? 'bg-[#e74c3c]/20 border border-[#e74c3c]/60 text-[#ff8b80]'
                  : 'bg-[#00b4d8]/20 border border-[#00b4d8]/60 text-[#00b4d8]'
              }`}
            >
              <span
                className={`inline-block w-2 h-2 rounded-full ${
                  toastIsError ? 'bg-[#e74c3c]' : 'bg-[#00b4d8]'
                }`}
              />
              <span>{toastMsg}</span>
            </div>
          ) : (
            <span className="text-[11px] text-[#799ab8]">
              OpenWare v1.10 · DuckDB Columnar · OCSF/ECS · STIX 2.1 · MISP · OpenIOC
            </span>
          )}
          <button
            onClick={onClose}
            className="bg-[#143554] hover:bg-[#1b4975] text-white text-[11px] font-semibold px-3 py-1 rounded cursor-pointer transition-colors"
          >
            Close
          </button>
        </div>
      </div>
    </div>,
    document.body
  );
};
