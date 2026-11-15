import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { useTelemetryContext } from '../context/TelemetryContext';
import { ExportReportModal, DownloadSampleModal, RuleSynthesisModal } from '../components/modals';
import { IntelPivotDropdown } from '../components/common/IntelPivotDropdown';

export const ReportView: React.FC = () => {
  const navigate = useNavigate();
  const { sessionId: pathSessionId } = useParams<{ sessionId?: string }>();
  const [searchParams] = useSearchParams();
  const querySessionId = searchParams.get('session');
  const targetSessionId = pathSessionId || querySessionId;

  const { session, verdict, events = [], networkSinks = [], rehydrateSession, loadSession } = useTelemetryContext();
  const [copyFeedback, setCopyFeedback] = useState<string | null>(null);
  const [showExportModal, setShowExportModal] = useState(false);
  const [showDownloadModal, setShowDownloadModal] = useState(false);
  const [showRuleModal, setShowRuleModal] = useState(false);
  const [c2SinksData, setC2SinksData] = useState<any>(null);
  const [botnetData, setBotnetData] = useState<any>(null);

  useEffect(() => {
    if (!targetSessionId || targetSessionId === 'standby' || targetSessionId === session.id) {
      return;
    }

    let isMounted = true;
    fetch(`/api/v1/vault/${targetSessionId}`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!isMounted) return;
        if (data) {
          rehydrateSession(data);
        } else {
          loadSession(targetSessionId);
        }
      })
      .catch(() => {
        if (isMounted) loadSession(targetSessionId);
      });

    return () => {
      isMounted = false;
    };
  }, [targetSessionId, session.id, rehydrateSession, loadSession]);

  const isStandby = session.id === 'standby';
  const effectiveScore = isStandby ? 0 : verdict.score;
  const effectiveVerdict = isStandby ? 'STANDBY' : verdict.verdict;

  // Authoritative thresholds aligned with backend: >= 60 Malicious, 30-59 Suspicious, < 30 Clean
  const isMalicious = !isStandby && (effectiveScore >= 60 || effectiveVerdict === 'MALICIOUS');
  const isSuspicious = !isStandby && !isMalicious && (effectiveScore >= 30 || effectiveVerdict === 'SUSPICIOUS');
  const isClean = !isStandby && !isMalicious && !isSuspicious;

  const sampleName = session.sample?.name || (isStandby ? 'Awaiting Sample' : 'sample.bin');
  const sha256 = session.sample?.sha256 || 'N/A';
  const sha1 = 'N/A';
  const md5 = session.sample?.md5 || 'N/A';
  const ssdeep = 'N/A';
  const fileSize = session.sample?.sizeBytes
    ? session.sample.sizeBytes < 1024
      ? `${session.sample.sizeBytes} B`
      : session.sample.sizeBytes < 1024 * 1024
      ? `${(session.sample.sizeBytes / 1024).toFixed(1)} KB`
      : `${(session.sample.sizeBytes / (1024 * 1024)).toFixed(2)} MB`
    : 'N/A';
  const fileType = isStandby
    ? 'N/A'
    : session.sample?.architecture && session.sample.architecture !== 'Unknown'
    ? session.sample.architecture
    : sampleName.endsWith('.sh')
    ? 'POSIX Shell Script (executable)'
    : sampleName.endsWith('.exe')
    ? 'PE32+ Executable (GUI) x86-64'
    : sampleName.endsWith('.com')
    ? 'MS-DOS COM Executable'
    : session.sample?.mimeType || 'Binary Executable';

  const threatName = verdict.detectedSignatures?.[0]
    ? verdict.detectedSignatures[0]
    : isStandby
    ? 'Standby.Idle'
    : isMalicious
    ? 'Malware.Detected'
    : isSuspicious
    ? 'Suspicious.Generic'
    : 'Clean.Benign';

  const osDisplayLabel = useMemo(() => {
    if (isStandby) return 'Hypervisor Standby';
    const raw = (session.osProfile || '').toLowerCase();
    if (raw.includes('ubuntu')) return '🐧 Ubuntu 24.04 LTS';
    if (raw.includes('alpine') || raw.includes('linux')) return '🏔️ Alpine Linux 3.19';
    return '🪟 Windows 10 Pro 64-bit';
  }, [isStandby, session.osProfile]);

  const observedMitre = useMemo(() => verdict.mitreTechniques || [], [verdict.mitreTechniques]);

  const mitreMatrixColumns = useMemo(() => {
    const normalizeTactic = (val: string) =>
      val.toLowerCase().replace(/&/g, 'and').replace(/\s+/g, ' ').trim();

    const tactics = [
      'Initial Access',
      'Execution',
      'Persistence',
      'Privilege Escalation',
      'Defense Evasion',
      'Credential Access',
      'Discovery',
      'Lateral Movement',
      'Collection',
      'Command and Control',
      'Exfiltration',
      'Impact',
    ];

    return tactics.map((tactic) => {
      const targetNorm = normalizeTactic(tactic);
      const matched = observedMitre.filter((m) => normalizeTactic(m.tactic || '') === targetNorm);
      return { tactic, items: matched };
    });
  }, [observedMitre]);

  const uniqueProcesses = useMemo(() => {
    const pids = new Map<number, { pid: number; ppid: number; name: string; cmdline: string; risk: string }>();
    events.forEach((e) => {
      if (e.actor?.pid && !pids.has(e.actor.pid)) {
        pids.set(e.actor.pid, {
          pid: e.actor.pid,
          ppid: e.actor.ppid || 0,
          name: e.actor.exe ? e.actor.exe.split(/[\\/]/).pop() || e.actor.exe : (session.sample?.name || 'process'),
          cmdline: e.actor.cmdline || e.actor.exe || 'process',
          risk: e.severity === 'malicious' ? 'Malicious' : e.severity === 'suspicious' ? 'Suspicious' : 'Clean',
        });
      }
    });
    return Array.from(pids.values());
  }, [events, session.sample?.name]);

  const networkRows = useMemo(() => {
    if (networkSinks.length > 0) {
      return networkSinks.map((s) => ({
        proto: (s.type || 'TCP').toUpperCase(),
        dest: s.request,
        method: s.type === 'dns' ? 'Query (A)' : s.status === 'sinked' ? 'GET :80' : 'CONNECT',
        status: s.status === 'sinked' ? 'Sinked / Captured' : 'Interception Active',
        bytes: `${s.bytes} b`,
        alert: s.ids_alerts?.[0]?.name || '[AIR-GAP SINK] Traffic Intercepted',
      }));
    }
    return [];
  }, [networkSinks]);

  const handleCopy = (text: string, label: string) => {
    navigator.clipboard.writeText(text);
    setCopyFeedback(`Copied ${label} to clipboard!`);
    setTimeout(() => setCopyFeedback(null), 2000);
  };

  const activeSessionId = (targetSessionId && targetSessionId !== 'standby')
    ? targetSessionId
    : (session.id !== 'standby' ? session.id : 'standby');

  useEffect(() => {
    if (!activeSessionId || activeSessionId === 'standby') return;
    let isMounted = true;
    fetch(`/api/v1/sessions/${activeSessionId}/c2/sinks`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (isMounted && data) setC2SinksData(data);
      })
      .catch(() => {});

    fetch(`/api/v1/sessions/${activeSessionId}/botnet/telemetry`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (isMounted && data) setBotnetData(data);
      })
      .catch(() => {});

    return () => {
      isMounted = false;
    };
  }, [activeSessionId]);

  const handlePrint = () => {
    window.print();
  };

  const handleDownloadJson = () => {
    window.open(`/api/v1/sessions/${activeSessionId}/report.json`, '_blank');
  };

  const handleDownloadPcap = () => {
    window.open(`/api/v1/sessions/${activeSessionId}/capture.pcap`, '_blank');
  };

  const handleDownloadSample = () => {
    setShowDownloadModal(true);
  };

  return (
    <div className="flex-1 flex flex-col h-full overflow-y-auto bg-[#0a1929] text-[#cfddec] p-6 lg:p-8 select-none">
      {copyFeedback && (
        <div className="fixed top-4 right-6 z-50 bg-[#00b4d8] text-[#000] text-xs font-bold px-4 py-2 rounded shadow-2xl animate-fade-in font-mono">
          ✓ {copyFeedback}
        </div>
      )}

      <div className="report-executive-dossier">
        {/* Top Action Toolbar */}
        <div className="report-dossier-toolbar gap-3">
          <div className="toolbar-brand min-w-0">
            <svg
              className="ar-logo-mark shrink-0"
              viewBox="0 0 24 24"
              fill="none"
              stroke="#00b4d8"
              strokeWidth="2"
              style={{ width: '22px', height: '22px' }}
            >
              <path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z" fill="rgba(0,180,216,0.15)" />
              <circle cx="12" cy="12" r="3" fill="#00b4d8" />
            </svg>
            <div className="toolbar-brand-text whitespace-nowrap">
              OPENWARE <span style={{ color: '#00b4d8' }}>v0.1</span>
            </div>
            <span className="report-meta-pill whitespace-nowrap">TASK #{activeSessionId}</span>
            <span className="report-meta-pill hidden xl:inline-block whitespace-nowrap">EXECUTIVE DOSSIER</span>
          </div>

          <div className="flex items-center gap-1.5 flex-nowrap shrink-0">
            <button className="hbtn" onClick={handlePrint} title="Printable dossier">
              🖨️ Print
            </button>
            <button className="hbtn" onClick={() => setShowExportModal(true)} title="Export PDF and forensic artifacts">
              📑 Export Artifacts
            </button>
            <button className="hbtn" onClick={handleDownloadJson} title="Export full JSON">
              📄 JSON
            </button>
            <button className="hbtn" onClick={handleDownloadPcap} title="Download network PCAP">
              🦈 PCAP
            </button>
            <button
              className="hbtn"
              onClick={() => {
                window.open(`/api/v1/sessions/${activeSessionId}/iocs/export?format=stix2`, '_blank');
                handleCopy('STIX 2.1 Bundle Exported', 'STIX 2.1');
              }}
            >
              🎯 STIX 2.1
            </button>
            <button
              className="hbtn"
              onClick={() => setShowRuleModal(true)}
              style={{ background: 'rgba(0, 210, 255, 0.15)', color: '#00d2ff', border: '1px solid rgba(0, 210, 255, 0.4)', fontWeight: 600 }}
              title="View and export auto-synthesized Sigma YAML, YARA, and Suricata detection rules"
            >
              ⚡ Synthesized Rules
            </button>
            <button
              className="hbtn"
              style={{ background: '#00b4d8', color: '#000', fontWeight: 700 }}
              onClick={handleDownloadSample}
            >
              ⬇ Sample ZIP
            </button>
          </div>
        </div>


        {/* Executive Summary Banner */}
        <div className="report-exec-banner">
          <div className="exec-gauge-col">
            <div
              className="exec-circular-gauge"
              style={{
                borderColor: isStandby ? '#1c4a75' : isMalicious ? '#e74c3c' : isSuspicious ? '#f39c12' : '#2ecc71',
                boxShadow: isStandby
                  ? 'none'
                  : isMalicious
                  ? '0 0 18px rgba(231, 76, 60, 0.4)'
                  : isSuspicious
                  ? '0 0 18px rgba(243, 156, 18, 0.4)'
                  : '0 0 18px rgba(46, 204, 113, 0.4)',
              }}
            >
              <div className="exec-gauge-inner">
                <span className="exec-score-val">{effectiveScore}</span>
                <span className="exec-score-sub">/ 100</span>
              </div>
            </div>
            <span
              className="exec-gauge-status"
              style={{ color: isStandby ? '#799ab8' : isMalicious ? '#e74c3c' : isSuspicious ? '#f39c12' : '#2ecc71' }}
            >
              {isStandby ? 'STANDBY / IDLE' : isMalicious ? 'MALICIOUS THREAT' : isSuspicious ? 'SUSPICIOUS THREAT' : 'CLEAN / BENIGN'}
            </span>
          </div>

          <div className="exec-threat-col">
            <div className="exec-threat-header">
              <span
                className="exec-threat-badge"
                style={{ background: isStandby ? '#143554' : isMalicious ? '#e74c3c' : isSuspicious ? '#f39c12' : '#2ecc71' }}
              >
                {threatName}
              </span>
              <span className="exec-threat-badge-sub">
                {isStandby ? 'AWAITING SESSION SELECTION' : `CONFIDENCE ${Math.round((verdict.confidence || 1) * 100)}% (STATIC + BEHAVIORAL + IDS)`}
              </span>
            </div>
            <h2 className="exec-file-title">{sampleName}</h2>
            <p className="exec-summary-text">
              {isStandby
                ? 'Select a detonation session from Threat Vault or launch a new sample in the Sandbox Cockpit to view its forensic dossier.'
                : verdict.detectedSignatures?.length
                ? `Detonation observed ${verdict.detectedSignatures.join(', ')} across guest memory and process tree. Threat score: ${effectiveScore}/100 with ${observedMitre.length} observed MITRE ATT&CK technique${observedMitre.length === 1 ? '' : 's'}.`
                : `${sampleName} executed inside air-gapped microVM sandbox with verdict ${effectiveVerdict} (Score: ${effectiveScore}/100).`}
            </p>
            {(observedMitre.length > 0 || (verdict.detectedSignatures?.length || 0) > 0) && (
              <div className="exec-tags-strip">
                {(observedMitre.length > 0 ? observedMitre : (verdict.detectedSignatures || [])).map((tag, idx) => (
                  <span key={idx} className="exec-tag warning">
                    {typeof tag === 'string' ? tag : (tag.name || tag.id)}
                  </span>
                ))}
              </div>
            )}
            {verdict.malpedia && (
              <div className="mt-2.5 p-2 rounded bg-indigo-950/60 border border-indigo-500/50 flex items-center justify-between text-xs font-mono">
                <div className="flex items-center gap-2">
                  <span className="text-sm">🛡️</span>
                  <div>
                    <span className="text-indigo-300 font-bold">Malpedia Canonical:</span>{' '}
                    <strong className="text-white">{verdict.malpedia.canonical_name}</strong>{' '}
                    <span className="text-indigo-400 text-[11px]">({verdict.malpedia.family_id})</span>
                    <span className="ml-2 px-1.5 py-0.2 rounded bg-indigo-900 text-indigo-200 border border-indigo-700 uppercase text-[9px]">
                      {verdict.malpedia.category}
                    </span>
                  </div>
                </div>
                {verdict.malpedia.references && verdict.malpedia.references.length > 0 && (
                  <a
                    href={verdict.malpedia.references[0]}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-cyan-400 hover:text-cyan-300 text-[11px] underline flex items-center gap-0.5"
                  >
                    <span>CAAD Link</span>
                    <span>↗</span>
                  </a>
                )}
              </div>
            )}
          </div>

          <div className="exec-env-col">
            <div className="exec-env-item">
              <span className="exec-env-lbl">ENVIRONMENT</span>
              <span className="exec-env-val">{osDisplayLabel}</span>
            </div>
            <div className="exec-env-item">
              <span className="exec-env-lbl">DETONATION TIME</span>
              <span className="exec-env-val">{isStandby ? 'N/A' : `${session.durationSec || 120}s`}</span>
            </div>
            <div className="exec-env-item">
              <span className="exec-env-lbl">ANALYSIS DATE</span>
              <span className="exec-env-val">
                {session.startedAt ? new Date(session.startedAt).toUTCString() : 'N/A'}
              </span>
            </div>
            <div className="exec-env-item">
              <span className="exec-env-lbl">ROUTING</span>
              <span className="exec-env-val">
                {isStandby ? 'N/A' : session.isAirGapped ? 'Air-Gapped Synthetic Sink' : 'Direct via MitM TLS Intercept'}
              </span>
            </div>
          </div>
        </div>

        {/* Cryptographic Hash Grid */}
        <div className="report-hash-grid">
          <div className="hash-grid-cell">
            <div className="flex items-center justify-between">
              <span className="hash-key">SHA-256</span>
              {sha256 !== 'N/A' && <IntelPivotDropdown value={sha256} type="hash" compact />}
            </div>
            <code className="hash-val" onClick={() => sha256 !== 'N/A' && handleCopy(sha256, 'SHA-256')}>
              {sha256}{sha256 !== 'N/A' ? ' 📋' : ''}
            </code>
          </div>
          <div className="hash-grid-cell">
            <span className="hash-key">SHA-1</span>
            <code className="hash-val">{sha1}</code>
          </div>
          <div className="hash-grid-cell">
            <div className="flex items-center justify-between">
              <span className="hash-key">MD5</span>
              {md5 !== 'N/A' && <IntelPivotDropdown value={md5} type="hash" compact />}
            </div>
            <code className="hash-val" onClick={() => md5 !== 'N/A' && handleCopy(md5, 'MD5')}>
              {md5}{md5 !== 'N/A' ? ' 📋' : ''}
            </code>
          </div>
          <div className="hash-grid-cell">
            <span className="hash-key">SSDEEP</span>
            <code className="hash-val">{ssdeep}</code>
          </div>
          <div className="hash-grid-cell">
            <span className="hash-key">FILE SIZE</span>
            <span className="hash-val-normal">{fileSize}</span>
          </div>
          <div className="hash-grid-cell">
            <span className="hash-key">MIME / FILE TYPE</span>
            <span className="hash-val-normal">{fileType}</span>
          </div>
        </div>

        {/* Section 1: MITRE ATT&CK Matrix Grid (12 Tactics Derived Dynamically) */}
        <div className="report-section-card">
          <div className="report-card-header">
            <div className="report-card-title">
              <span style={{ color: '#e74c3c' }}>🎯</span>
              <span>
                MITRE ATT&amp;CK® Enterprise Matrix Mapping ({observedMitre.length} Observed{' '}
                {observedMitre.length === 1 ? 'Technique' : 'Techniques'})
              </span>
            </div>
            <button
              className="hbtn"
              onClick={() => navigate(activeSessionId !== 'standby' ? `/sandbox?session=${activeSessionId}` : '/sandbox')}
            >
              Open Live Cockpit ATT&amp;CK ›
            </button>
          </div>
          <div className="report-mitre-horizontal">
            {mitreMatrixColumns.map((col) => (
              <div key={col.tactic} className="mitre-tactic-col">
                <div className="mitre-tactic-header">
                  <span>{col.tactic}</span>
                  <span style={{ color: col.items.length > 0 ? '#e74c3c' : '#799ab8' }}>{col.items.length}</span>
                </div>
                <div className="mitre-techniques-list">
                  {col.items.length === 0 ? (
                    <div className="mitre-technique-card clean opacity-60">
                      <div className="mitre-tech-id">—</div>
                      <div className="mitre-tech-name">None observed</div>
                    </div>
                  ) : (
                    col.items.map((tech, tIdx) => (
                      <div
                        key={`${tech.id}-${tIdx}`}
                        className={`mitre-technique-card ${(tech.confidence || 0.8) >= 0.85 ? 'danger' : 'warning'}`}
                      >
                        <div className="mitre-tech-id">{tech.id}</div>
                        <div className="mitre-tech-name">{tech.name}</div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Section 2: Key Process Execution Hierarchy */}
        <div className="report-section-card">
          <div className="report-card-header">
            <div className="report-card-title">
              <span style={{ color: '#00b4d8' }}>⚡</span>
              <span>Key Process Execution Hierarchy ({uniqueProcesses.length} Monitored {uniqueProcesses.length === 1 ? 'Process' : 'Processes'})</span>
            </div>
            <button
              className="hbtn"
              onClick={() => navigate(activeSessionId !== 'standby' ? `/sandbox?session=${activeSessionId}` : '/sandbox')}
            >
              View Live Cockpit Graph ›
            </button>
          </div>
          <table className="report-table">
            <thead>
              <tr>
                <th>PID</th>
                <th>PPID</th>
                <th>PROCESS NAME</th>
                <th>COMMAND LINE</th>
                <th>VERDICT</th>
                <th>ACTIONS</th>
              </tr>
            </thead>
            <tbody>
              {uniqueProcesses.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', padding: '24px', color: '#799ab8', fontFamily: 'var(--font-mono)' }}>
                    No process events recorded for this session
                  </td>
                </tr>
              ) : (
                uniqueProcesses.map((proc, idx) => (
                  <tr key={idx}>
                    <td style={{ fontFamily: 'var(--font-mono)', color: '#00b4d8', fontWeight: 700 }}>{proc.pid}</td>
                    <td style={{ fontFamily: 'var(--font-mono)', color: '#799ab8' }}>{proc.ppid}</td>
                    <td style={{ fontWeight: 700, color: '#fff' }}>{proc.name}</td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <code style={{ fontFamily: 'var(--font-mono)', fontSize: '11px', color: '#9bb7d4', flex: 1 }}>{proc.cmdline}</code>
                        <button
                          className="hbtn"
                          style={{ padding: '2px 6px', fontSize: '10px' }}
                          onClick={() => handleCopy(proc.cmdline, 'Command')}
                          title="Copy Command"
                        >
                          📋
                        </button>
                      </div>
                    </td>
                    <td>
                      <span style={{ color: proc.risk.includes('Malicious') ? '#e74c3c' : proc.risk.includes('Suspicious') ? '#f39c12' : '#2ecc71', fontWeight: 700 }}>
                        {proc.risk}
                      </span>
                    </td>
                    <td>
                      <button
                        className="hbtn"
                        onClick={() => navigate(activeSessionId !== 'standby' ? `/sandbox?session=${activeSessionId}` : '/sandbox')}
                      >
                        Details ›
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Section 3: Network & DNS Communication Dossier */}
        <div className="report-section-card">
          <div className="report-card-header">
            <div className="report-card-title">
              <span style={{ color: '#2ecc71' }}>📡</span>
              <span>Network &amp; DNS Communication Dossier</span>
            </div>
            <button
              className="hbtn"
              onClick={() => navigate(activeSessionId !== 'standby' ? `/sandbox?session=${activeSessionId}` : '/sandbox')}
            >
              View All IOCs in Cockpit ›
            </button>
          </div>
          <table className="report-table">
            <thead>
              <tr>
                <th>PROTOCOL</th>
                <th>DESTINATION / HOST</th>
                <th>METHOD / PORT</th>
                <th>STATUS</th>
                <th>LENGTH</th>
                <th>SURICATA IDS ALERT TAG</th>
              </tr>
            </thead>
            <tbody>
              {networkRows.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', padding: '24px', color: '#799ab8', fontFamily: 'var(--font-mono)' }}>
                    No network connections recorded for this sample
                  </td>
                </tr>
              ) : (
                networkRows.map((net, idx) => (
                  <tr key={idx}>
                    <td>
                      <span
                        style={{
                          background: '#143554',
                          color: net.proto === 'HTTP' ? '#2ecc71' : net.proto === 'DNS' ? '#00b4d8' : '#f39c12',
                          padding: '2px 6px',
                          borderRadius: '3px',
                          fontWeight: 700,
                          fontSize: '10px',
                        }}
                      >
                        {net.proto}
                      </span>
                    </td>
                    <td>
                      <code style={{ color: '#fff', fontFamily: 'var(--font-mono)' }}>{net.dest}</code>
                    </td>
                    <td>{net.method}</td>
                    <td>
                      <span style={{ color: '#2ecc71', fontWeight: 700 }}>{net.status}</span>
                    </td>
                    <td>{net.bytes}</td>
                    <td>
                      <span style={{ color: net.alert.includes('MALWARE') ? '#e74c3c' : '#f39c12', fontWeight: 700 }}>{net.alert}</span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Section 4: Adversary Protocol Sinks & Interactive C2 Emulation */}
        {c2SinksData && (
          <div className="report-section-card">
            <div className="report-card-header">
              <div className="report-card-title">
                <span style={{ color: '#00d2ff' }}>🛡️</span>
                <span>Adversary Protocol Sinks &amp; C2 Emulation Dossier</span>
              </div>
              <button
                className="hbtn"
                onClick={() => navigate(activeSessionId !== 'standby' ? `/sandbox?session=${activeSessionId}` : '/sandbox')}
              >
                Inspect in Cockpit C2 Deck ›
              </button>
            </div>

            {/* C2 Frameworks Attribution */}
            {c2SinksData.c2_fingerprints && c2SinksData.c2_fingerprints.length > 0 && (
              <div style={{ marginBottom: '16px' }}>
                <div style={{ fontSize: '11px', fontWeight: 700, color: '#f39c12', textTransform: 'uppercase', marginBottom: '8px' }}>
                  Identified Adversary C2 Frameworks ({c2SinksData.c2_fingerprints.length})
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '8px' }}>
                  {c2SinksData.c2_fingerprints.map((fp: any, idx: number) => (
                    <div key={idx} style={{ background: '#112233', border: '1px solid #1e3a5f', borderRadius: '4px', padding: '10px' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                        <span style={{ fontWeight: 700, color: '#00d2ff' }}>{fp.framework}</span>
                        <span style={{ fontSize: '10px', background: '#0a1929', color: '#2ecc71', padding: '2px 6px', borderRadius: '3px' }}>
                          {Math.round((fp.confidence || 0.9) * 100)}% Match
                        </span>
                      </div>
                      <div style={{ fontSize: '11px', color: '#9bb7d4', fontFamily: 'var(--font-mono)' }}>
                        Technique: {fp.technique_id}
                      </div>
                      {fp.matched_indicators && (
                        <div style={{ fontSize: '10px', color: '#799ab8', marginTop: '4px' }}>
                          {fp.matched_indicators.join(' • ')}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Captured Credentials List */}
            {c2SinksData.fake_services?.captured_credentials && c2SinksData.fake_services.captured_credentials.length > 0 && (
              <div style={{ marginBottom: '16px' }}>
                <div style={{ fontSize: '11px', fontWeight: 700, color: '#e74c3c', textTransform: 'uppercase', marginBottom: '8px' }}>
                  Stolen Credentials Intercepted in Sinks ({c2SinksData.fake_services.captured_credentials.length})
                </div>
                <table className="report-table">
                  <thead>
                    <tr>
                      <th>PROTOCOL</th>
                      <th>USERNAME</th>
                      <th>PASSWORD / HASH</th>
                      <th>CLIENT IP</th>
                    </tr>
                  </thead>
                  <tbody>
                    {c2SinksData.fake_services.captured_credentials.map((c: any, idx: number) => (
                      <tr key={idx}>
                        <td style={{ color: '#00d2ff', fontWeight: 700 }}>{c.protocol}</td>
                        <td style={{ color: '#fff', fontFamily: 'var(--font-mono)' }}>{c.username}</td>
                        <td style={{ color: '#e74c3c', fontFamily: 'var(--font-mono)' }}>{c.password || '[NTLM Capture]'}</td>
                        <td style={{ color: '#9bb7d4', fontFamily: 'var(--font-mono)' }}>{c.client_ip}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {/* Captured Files List */}
            {c2SinksData.fake_services?.captured_files && c2SinksData.fake_services.captured_files.length > 0 && (
              <div>
                <div style={{ fontSize: '11px', fontWeight: 700, color: '#00d2ff', textTransform: 'uppercase', marginBottom: '8px' }}>
                  Defanged Exfiltrated Uploads ({c2SinksData.fake_services.captured_files.length})
                </div>
                <table className="report-table">
                  <thead>
                    <tr>
                      <th>ORIGINAL FILE</th>
                      <th>DEFANGED NAME</th>
                      <th>PROTOCOL</th>
                      <th>SIZE</th>
                      <th>SHA256</th>
                    </tr>
                  </thead>
                  <tbody>
                    {c2SinksData.fake_services.captured_files.map((f: any, idx: number) => (
                      <tr key={idx}>
                        <td style={{ color: '#fff' }}>{f.filename}</td>
                        <td style={{ color: '#f39c12', fontFamily: 'var(--font-mono)' }}>{f.defanged_name}</td>
                        <td style={{ color: '#00d2ff' }}>{f.protocol}</td>
                        <td>{f.size_bytes} B</td>
                        <td><code style={{ fontSize: '10px' }}>{f.sha256}</code></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* IoT Hardware & Botnet Simulation Intelligence Card */}
        {botnetData && (botnetData.total_logins > 0 || botnetData.total_attacks > 0 || botnetData.stage2_downloads?.length > 0 || session.osProfile?.includes('mips') || session.osProfile?.includes('arm')) && (
          <div className="report-card">
            <div className="report-card-header">
              <div>
                <div className="report-card-title">📡 IOT HARDWARE &amp; BOTNET INTELLIGENCE (MIRAI / TELNET / CNC)</div>
                <div className="report-card-subtitle">
                  Trapped brute-force credentials, decoded binary C2 attack tasks, and carved stage-2 download URLs.
                </div>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '12px', margin: '14px 0' }}>
              <div style={{ padding: '10px 14px', background: '#071322', borderRadius: '4px', border: '1px solid #143554' }}>
                <div style={{ fontSize: '11px', color: '#799ab8' }}>TELNET BRUTE-FORCE LOGINS</div>
                <div style={{ fontSize: '18px', fontWeight: 700, color: '#2ecc71', fontFamily: 'var(--font-mono)' }}>
                  {botnetData.telnet_attempts?.filter((t: any) => t.login_success).length || 0} / {botnetData.telnet_attempts?.length || 0}
                </div>
              </div>

              <div style={{ padding: '10px 14px', background: '#071322', borderRadius: '4px', border: '1px solid #143554' }}>
                <div style={{ fontSize: '11px', color: '#799ab8' }}>MIRAI ATTACK TASKS DECODED</div>
                <div style={{ fontSize: '18px', fontWeight: 700, color: '#e74c3c', fontFamily: 'var(--font-mono)' }}>
                  {botnetData.mirai_attacks?.length || 0}
                </div>
              </div>

              <div style={{ padding: '10px 14px', background: '#071322', borderRadius: '4px', border: '1px solid #143554' }}>
                <div style={{ fontSize: '11px', color: '#799ab8' }}>CARVED DOWNSTREAM URLS</div>
                <div style={{ fontSize: '18px', fontWeight: 700, color: '#f39c12', fontFamily: 'var(--font-mono)' }}>
                  {botnetData.stage2_downloads?.length || 0}
                </div>
              </div>
            </div>

            {/* Telnet Credentials Table */}
            {botnetData.telnet_attempts && botnetData.telnet_attempts.length > 0 && (
              <div style={{ marginBottom: '16px' }}>
                <div style={{ fontSize: '11px', fontWeight: 700, color: '#00d2ff', textTransform: 'uppercase', marginBottom: '8px' }}>
                  Captured Telnet Probes ({botnetData.telnet_attempts.length})
                </div>
                <table className="report-table">
                  <thead>
                    <tr>
                      <th>TIMESTAMP</th>
                      <th>CLIENT</th>
                      <th>CREDENTIALS</th>
                      <th>RESULT</th>
                      <th>CARVED COMMANDS</th>
                    </tr>
                  </thead>
                  <tbody>
                    {botnetData.telnet_attempts.map((att: any, idx: number) => (
                      <tr key={idx}>
                        <td style={{ color: '#799ab8', fontFamily: 'var(--font-mono)' }}>
                          {att.timestamp ? new Date(att.timestamp).toLocaleTimeString() : 'N/A'}
                        </td>
                        <td style={{ color: '#00d2ff', fontFamily: 'var(--font-mono)' }}>
                          {att.client_ip}:{att.client_port}
                        </td>
                        <td style={{ fontFamily: 'var(--font-mono)' }}>
                          <span style={{ color: '#fff', fontWeight: 700 }}>{att.username}</span> : <span style={{ color: '#f39c12' }}>{att.password_masked}</span>
                        </td>
                        <td>
                          {att.login_success ? (
                            <span style={{ color: '#2ecc71', fontWeight: 700 }}>AUTHENTICATED</span>
                          ) : (
                            <span style={{ color: '#e74c3c' }}>REJECTED</span>
                          )}
                        </td>
                        <td style={{ fontFamily: 'var(--font-mono)', fontSize: '11px', color: '#cbd5e1' }}>
                          {att.commands && att.commands.length > 0 ? att.commands.join('; ') : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {/* Mirai Flood Tasks Table */}
            {botnetData.mirai_attacks && botnetData.mirai_attacks.length > 0 && (
              <div style={{ marginBottom: '16px' }}>
                <div style={{ fontSize: '11px', fontWeight: 700, color: '#e74c3c', textTransform: 'uppercase', marginBottom: '8px' }}>
                  Decoded Mirai Binary Flood Attack Directives ({botnetData.mirai_attacks.length})
                </div>
                <table className="report-table">
                  <thead>
                    <tr>
                      <th>ATTACK VECTOR</th>
                      <th>TARGET IP:PORT</th>
                      <th>DURATION</th>
                      <th>METADATA FLAGS</th>
                    </tr>
                  </thead>
                  <tbody>
                    {botnetData.mirai_attacks.map((atk: any, idx: number) => (
                      <tr key={idx}>
                        <td style={{ color: '#e74c3c', fontWeight: 700, fontFamily: 'var(--font-mono)' }}>
                          {atk.attack_type?.toUpperCase()}
                        </td>
                        <td style={{ color: '#00d2ff', fontWeight: 700, fontFamily: 'var(--font-mono)' }}>
                          {atk.target_ip}:{atk.target_port}
                        </td>
                        <td style={{ color: '#f39c12', fontFamily: 'var(--font-mono)' }}>
                          {atk.duration_sec}s
                        </td>
                        <td style={{ color: '#799ab8', fontFamily: 'var(--font-mono)', fontSize: '11px' }}>
                          {JSON.stringify(atk.extra_flags)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* Automated Detection Rule Synthesis Card */}
        <div className="report-card">
          <div className="report-card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <div className="report-card-title">⚡ AUTOMATED DETECTION RULE SYNTHESIS (SIGMA / YARA / SURICATA)</div>
              <div className="report-card-subtitle">
                Auto-compiled production detection rules benchmarked against 50+ benign system binaries (&lt; 2% FP validated).
              </div>
            </div>
            <button
              onClick={() => setShowRuleModal(true)}
              style={{
                background: 'rgba(0, 210, 255, 0.2)',
                border: '1px solid #00d2ff',
                color: '#00d2ff',
                padding: '6px 12px',
                borderRadius: '4px',
                fontSize: '11px',
                fontWeight: 700,
                cursor: 'pointer',
              }}
            >
              Open Rule Synthesizer Modal ↗
            </button>
          </div>
          <div style={{ padding: '14px', background: '#071322', borderRadius: '4px', border: '1px solid #143554', marginTop: '10px', fontSize: '12px', color: '#9bb7d4' }}>
            Production rules generated from this session&apos;s process tree, unbacked RWX shellcode memory regions, and C2 sink network telemetry.
            Click &quot;Open Rule Synthesizer Modal&quot; above to inspect code, export files, or test against historical Threat Vault data with 1-click in Retro-Hunter.
          </div>
        </div>
      </div>

      <ExportReportModal
        isOpen={showExportModal}
        onClose={() => setShowExportModal(false)}
        sampleName={sampleName}
        taskId={activeSessionId}
        sessionId={activeSessionId}
      />
      <DownloadSampleModal
        isOpen={showDownloadModal}
        onClose={() => setShowDownloadModal(false)}
        sampleName={sampleName}
        sha256={session.sample?.sha256 || ''}
        sessionId={activeSessionId}
        taskId={activeSessionId}
      />
      <RuleSynthesisModal
        isOpen={showRuleModal}
        onClose={() => setShowRuleModal(false)}
        sessionId={activeSessionId}
      />
    </div>
  );
};
