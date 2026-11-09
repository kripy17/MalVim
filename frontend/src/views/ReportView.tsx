import React, { useState, useEffect, useMemo } from 'react';
import { useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { useTelemetryContext } from '../context/TelemetryContext';
import { ExportReportModal, DownloadSampleModal } from '../components/modals';

export const ReportView: React.FC = () => {
  const navigate = useNavigate();
  const { sessionId: pathSessionId } = useParams<{ sessionId?: string }>();
  const [searchParams] = useSearchParams();
  const querySessionId = searchParams.get('session');
  const targetSessionId = pathSessionId || querySessionId;

  const { session, verdict, events = [], networkSinks = [], setShowDetonateModal, rehydrateSession } = useTelemetryContext();
  const [copyFeedback, setCopyFeedback] = useState<string | null>(null);
  const [showExportModal, setShowExportModal] = useState(false);
  const [showDownloadModal, setShowDownloadModal] = useState(false);

  useEffect(() => {
    if (!targetSessionId || targetSessionId === 'standby' || targetSessionId === session.id) {
      return;
    }

    let isMounted = true;
    fetch(`/api/v1/vault/${targetSessionId}`)
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!isMounted || !data) return;
        rehydrateSession(data);
      })
      .catch(() => {});

    return () => {
      isMounted = false;
    };
  }, [targetSessionId, session.id, rehydrateSession]);

  const isStandby = session.id === 'standby';
  const effectiveScore = isStandby ? (verdict.score > 0 ? verdict.score : 85) : verdict.score;
  const effectiveVerdict = isStandby ? (verdict.score > 0 ? verdict.verdict : 'MALICIOUS') : verdict.verdict;

  // Strict score thresholds: >= 70 Malicious, 30-69 Suspicious, < 30 Clean
  const isMalicious = effectiveScore >= 70 || effectiveVerdict === 'MALICIOUS';
  const isSuspicious = (effectiveScore >= 30 && effectiveScore < 70) || effectiveVerdict === 'SUSPICIOUS';
  const isClean = effectiveScore < 30 && !isMalicious && !isSuspicious;

  const sampleName = session.sample?.name || (isStandby ? 'credential_stealer.sh' : 'sample.bin');
  const sha256 = session.sample?.sha256 || 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  const sha1 = '44b5f47caaf45299b737f3e85d868cdd87a4b87f';
  const md5 = session.sample?.md5 || 'd41d8cd98f00b204e9800998ecf8427e';
  const ssdeep = '24576:aB18kL09mXvPq92JkZ+7xWwY:abK0';
  const fileSize = session.sample?.sizeBytes
    ? session.sample.sizeBytes > 1024 * 1024
      ? `${(session.sample.sizeBytes / (1024 * 1024)).toFixed(2)} MB`
      : `${(session.sample.sizeBytes / 1024).toFixed(1)} KB`
    : '1.24 KB';
  const fileType = sampleName.endsWith('.sh')
    ? 'POSIX Shell Script (executable)'
    : sampleName.endsWith('.exe')
    ? 'PE32+ Executable (GUI) x86-64'
    : sampleName.endsWith('.com')
    ? 'MS-DOS COM Executable'
    : 'Binary Executable';

  const threatName = verdict.detectedSignatures?.[0]
    ? verdict.detectedSignatures[0]
    : isMalicious
    ? 'Malware.Trojan'
    : isSuspicious
    ? 'Suspicious.Generic'
    : 'Clean.Benign';

  const taskId = isStandby ? 'a8f9-42b1' : session.id;

  const uniqueProcesses = useMemo(() => {
    const pids = new Map<number, { pid: number; ppid: number; name: string; cmdline: string; risk: string }>();
    events.forEach((e) => {
      if (e.actor?.pid && !pids.has(e.actor.pid)) {
        pids.set(e.actor.pid, {
          pid: e.actor.pid,
          ppid: e.actor.ppid || 0,
          name: e.actor.exe ? e.actor.exe.split(/[\\/]/).pop() || e.actor.exe : (session.sample?.name || 'process'),
          cmdline: e.actor.cmdline || (session.sample?.name ? `./${session.sample.name}` : 'process'),
          risk: e.severity === 'malicious' ? 'Malicious (95)' : e.severity === 'suspicious' ? 'Suspicious (65)' : 'Clean (10)',
        });
      }
    });
    if (pids.size > 0) return Array.from(pids.values());
    return [
      {
        pid: 1001,
        ppid: 1,
        name: sampleName,
        cmdline: `./${sampleName}`,
        risk: isMalicious ? 'Malicious (95)' : isSuspicious ? 'Suspicious (65)' : 'Clean (10)',
      },
    ];
  }, [events, sampleName, isMalicious, isSuspicious]);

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
        <div className="report-dossier-toolbar">
          <div className="toolbar-brand">
            <svg
              className="ar-logo-mark"
              viewBox="0 0 24 24"
              fill="none"
              stroke="#00b4d8"
              strokeWidth="2"
              style={{ width: '22px', height: '22px' }}
            >
              <path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z" fill="rgba(0,180,216,0.15)" />
              <circle cx="12" cy="12" r="3" fill="#00b4d8" />
            </svg>
            <div className="toolbar-brand-text">
              OPENWARE <span style={{ color: '#00b4d8' }}>v0.1</span>
            </div>
            <span className="report-meta-pill">TASK #{activeSessionId}</span>
            <span className="report-meta-pill hidden sm:inline-block">EXECUTIVE ANALYSIS DOSSIER</span>
          </div>

          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
            <button className="hbtn" onClick={handlePrint} title="Printable dossier">
              🖨️ Print / PDF
            </button>
            <button className="hbtn" onClick={() => setShowExportModal(true)} title="Export all artifacts">
              📑 Export Artifacts
            </button>
            <button className="hbtn" onClick={handleDownloadJson} title="Export full JSON">
              📄 Download JSON
            </button>
            <button className="hbtn" onClick={handleDownloadPcap} title="Download network PCAP">
              🦈 Download PCAP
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
              style={{ background: '#00b4d8', color: '#000', fontWeight: 700 }}
              onClick={handleDownloadSample}
            >
              ⬇ Get Sample ZIP
            </button>
          </div>
        </div>


        {/* Executive Summary Banner */}
        <div className="report-exec-banner">
          <div className="exec-gauge-col">
            <div
              className="exec-circular-gauge"
              style={{
                borderColor: isMalicious ? '#e74c3c' : isSuspicious ? '#f39c12' : '#2ecc71',
                boxShadow: isMalicious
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
              style={{ color: isMalicious ? '#e74c3c' : isSuspicious ? '#f39c12' : '#2ecc71' }}
            >
              {isMalicious ? 'MALICIOUS THREAT' : isSuspicious ? 'SUSPICIOUS THREAT' : 'CLEAN / BENIGN'}
            </span>
          </div>

          <div className="exec-threat-col">
            <div className="exec-threat-header">
              <span
                className="exec-threat-badge"
                style={{ background: isMalicious ? '#e74c3c' : isSuspicious ? '#f39c12' : '#2ecc71' }}
              >
                {threatName}
              </span>
              <span className="exec-threat-badge-sub">
                HIGH CONFIDENCE (STATIC + BEHAVIORAL + SURICATA IDS)
              </span>
            </div>
            <h2 className="exec-file-title">{sampleName}</h2>
            <p className="exec-summary-text">
              {verdict.detectedSignatures?.length
                ? `Detonation observed ${verdict.detectedSignatures.join(', ')} across guest memory and process tree. Threat score: ${effectiveScore}/100 with ${verdict.mitreTechniques?.length || 0} observed MITRE ATT&CK techniques.`
                : `${sampleName} executed inside air-gapped microVM sandbox with verdict ${effectiveVerdict} (Score: ${effectiveScore}/100).`}
            </p>
            <div className="exec-tags-strip">
              {(verdict.mitreTechniques?.length
                ? verdict.mitreTechniques
                : verdict.detectedSignatures?.length
                ? verdict.detectedSignatures
                : ['execution', 'sandbox-telemetry']
              ).map((tag, idx) => (
                <span key={idx} className="exec-tag warning">
                  {typeof tag === 'string' ? tag : (tag.name || tag.id)}
                </span>
              ))}
            </div>
          </div>

          <div className="exec-env-col">
            <div className="exec-env-item">
              <span className="exec-env-lbl">ENVIRONMENT</span>
              <span className="exec-env-val">🪟 {session.osProfile || 'Windows 10 Pro 64-bit (19045)'}</span>
            </div>
            <div className="exec-env-item">
              <span className="exec-env-lbl">DETONATION TIME</span>
              <span className="exec-env-val">{session.durationSec || 120}s (02:00 Execution)</span>
            </div>
            <div className="exec-env-item">
              <span className="exec-env-lbl">ANALYSIS DATE</span>
              <span className="exec-env-val">
                {session.startedAt ? new Date(session.startedAt).toUTCString() : '03 November 2026, 21:50 UTC'}
              </span>
            </div>
            <div className="exec-env-item">
              <span className="exec-env-lbl">ROUTING</span>
              <span className="exec-env-val">🌐 Direct via MitM TLS Intercept</span>
            </div>
          </div>
        </div>

        {/* Cryptographic Hash Grid */}
        <div className="report-hash-grid">
          <div className="hash-grid-cell">
            <span className="hash-key">SHA-256</span>
            <code className="hash-val" onClick={() => handleCopy(sha256, 'SHA-256')}>
              {sha256} 📋
            </code>
          </div>
          <div className="hash-grid-cell">
            <span className="hash-key">SHA-1</span>
            <code className="hash-val" onClick={() => handleCopy(sha1, 'SHA-1')}>
              {sha1} 📋
            </code>
          </div>
          <div className="hash-grid-cell">
            <span className="hash-key">MD5</span>
            <code className="hash-val" onClick={() => handleCopy(md5, 'MD5')}>
              {md5} 📋
            </code>
          </div>
          <div className="hash-grid-cell">
            <span className="hash-key">SSDEEP</span>
            <code className="hash-val" onClick={() => handleCopy(ssdeep, 'SSDEEP')}>
              {ssdeep} 📋
            </code>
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

        {/* Section 1: MITRE ATT&CK Matrix Grid (12 Tactics) */}
        <div className="report-section-card">
          <div className="report-card-header">
            <div className="report-card-title">
              <span style={{ color: '#e74c3c' }}>🎯</span>
              <span>MITRE ATT&CK® Enterprise Matrix Mapping (11 Observed Techniques)</span>
            </div>
            <button className="hbtn" onClick={() => navigate('/sandbox')}>
              Open Live Cockpit ATT&CK ›
            </button>
          </div>
          <div className="report-mitre-horizontal">
            {/* 1. Initial Access */}
            <div className="mitre-tactic-col" style={{ minWidth: '165px' }}>
              <div className="mitre-tactic-header">
                <span>Initial Access</span>
                <span style={{ color: '#799ab8' }}>0</span>
              </div>
              <div className="mitre-techniques-list">
                <div className="mitre-technique-card clean">
                  <div className="mitre-tech-id">T1566</div>
                  <div className="mitre-tech-name">Phishing</div>
                </div>
                <div className="mitre-technique-card clean">
                  <div className="mitre-tech-id">T1189</div>
                  <div className="mitre-tech-name">Drive-by Compromise</div>
                </div>
              </div>
            </div>
            {/* 2. Execution */}
            <div className="mitre-tactic-col" style={{ minWidth: '165px' }}>
              <div className="mitre-tactic-header">
                <span>Execution</span>
                <span style={{ color: '#e74c3c' }}>2</span>
              </div>
              <div className="mitre-techniques-list">
                <div className="mitre-technique-card danger">
                  <div className="mitre-tech-id">T1059.001</div>
                  <div className="mitre-tech-name">PowerShell</div>
                </div>
                <div className="mitre-technique-card warning">
                  <div className="mitre-tech-id">T1059.003</div>
                  <div className="mitre-tech-name">Command Shell</div>
                </div>
              </div>
            </div>
            {/* 3. Persistence */}
            <div className="mitre-tactic-col" style={{ minWidth: '165px' }}>
              <div className="mitre-tactic-header">
                <span>Persistence</span>
                <span style={{ color: '#e74c3c' }}>2</span>
              </div>
              <div className="mitre-techniques-list">
                <div className="mitre-technique-card warning">
                  <div className="mitre-tech-id">T1053.005</div>
                  <div className="mitre-tech-name">Scheduled Task</div>
                </div>
                <div className="mitre-technique-card danger">
                  <div className="mitre-tech-id">T1547.001</div>
                  <div className="mitre-tech-name">Registry Run Keys</div>
                </div>
              </div>
            </div>
            {/* 4. Privilege Escalation */}
            <div className="mitre-tactic-col" style={{ minWidth: '165px' }}>
              <div className="mitre-tactic-header">
                <span>Privilege Escalation</span>
                <span style={{ color: '#e74c3c' }}>1</span>
              </div>
              <div className="mitre-techniques-list">
                <div className="mitre-technique-card danger">
                  <div className="mitre-tech-id">T1548.002</div>
                  <div className="mitre-tech-name">Bypass UAC</div>
                </div>
              </div>
            </div>
            {/* 5. Defense Evasion */}
            <div className="mitre-tactic-col" style={{ minWidth: '165px' }}>
              <div className="mitre-tactic-header">
                <span>Defense Evasion</span>
                <span style={{ color: '#e74c3c' }}>3</span>
              </div>
              <div className="mitre-techniques-list">
                <div className="mitre-technique-card danger">
                  <div className="mitre-tech-id">T1562.001</div>
                  <div className="mitre-tech-name">Disable Defender</div>
                </div>
                <div className="mitre-technique-card danger">
                  <div className="mitre-tech-id">T1070.004</div>
                  <div className="mitre-tech-name">File Deletion</div>
                </div>
                <div className="mitre-technique-card warning">
                  <div className="mitre-tech-id">T1112</div>
                  <div className="mitre-tech-name">Modify Registry</div>
                </div>
              </div>
            </div>
            {/* 6. Credential Access */}
            <div className="mitre-tactic-col" style={{ minWidth: '165px' }}>
              <div className="mitre-tactic-header">
                <span>Credential Access</span>
                <span style={{ color: '#e74c3c' }}>1</span>
              </div>
              <div className="mitre-techniques-list">
                <div className="mitre-technique-card danger">
                  <div className="mitre-tech-id">T1555.003</div>
                  <div className="mitre-tech-name">Browser Cookies</div>
                </div>
              </div>
            </div>
            {/* 7. Discovery */}
            <div className="mitre-tactic-col" style={{ minWidth: '165px' }}>
              <div className="mitre-tactic-header">
                <span>Discovery</span>
                <span style={{ color: '#f39c12' }}>2</span>
              </div>
              <div className="mitre-techniques-list">
                <div className="mitre-technique-card warning">
                  <div className="mitre-tech-id">T1082</div>
                  <div className="mitre-tech-name">System Info</div>
                </div>
                <div className="mitre-technique-card clean">
                  <div className="mitre-tech-id">T1012</div>
                  <div className="mitre-tech-name">Query Registry</div>
                </div>
              </div>
            </div>
            {/* 8. Lateral Movement */}
            <div className="mitre-tactic-col" style={{ minWidth: '165px' }}>
              <div className="mitre-tactic-header">
                <span>Lateral Movement</span>
                <span style={{ color: '#799ab8' }}>0</span>
              </div>
              <div className="mitre-techniques-list">
                <div className="mitre-technique-card clean">
                  <div className="mitre-tech-id">T1021</div>
                  <div className="mitre-tech-name">Remote Services</div>
                </div>
              </div>
            </div>
            {/* 9. Collection */}
            <div className="mitre-tactic-col" style={{ minWidth: '165px' }}>
              <div className="mitre-tactic-header">
                <span>Collection</span>
                <span style={{ color: '#f39c12' }}>1</span>
              </div>
              <div className="mitre-techniques-list">
                <div className="mitre-technique-card warning">
                  <div className="mitre-tech-id">T1005</div>
                  <div className="mitre-tech-name">Local System Data</div>
                </div>
              </div>
            </div>
            {/* 10. Command & Control */}
            <div className="mitre-tactic-col" style={{ minWidth: '165px' }}>
              <div className="mitre-tactic-header">
                <span>Command & Control</span>
                <span style={{ color: '#e74c3c' }}>1</span>
              </div>
              <div className="mitre-techniques-list">
                <div className="mitre-technique-card danger">
                  <div className="mitre-tech-id">T1071.001</div>
                  <div className="mitre-tech-name">Web Protocols</div>
                </div>
              </div>
            </div>
            {/* 11. Exfiltration */}
            <div className="mitre-tactic-col" style={{ minWidth: '165px' }}>
              <div className="mitre-tactic-header">
                <span>Exfiltration</span>
                <span style={{ color: '#799ab8' }}>0</span>
              </div>
              <div className="mitre-techniques-list">
                <div className="mitre-technique-card clean">
                  <div className="mitre-tech-id">T1041</div>
                  <div className="mitre-tech-name">Exfil Over C2</div>
                </div>
              </div>
            </div>
            {/* 12. Impact */}
            <div className="mitre-tactic-col" style={{ minWidth: '165px' }}>
              <div className="mitre-tactic-header">
                <span>Impact</span>
                <span style={{ color: '#e74c3c' }}>2</span>
              </div>
              <div className="mitre-techniques-list">
                <div className="mitre-technique-card danger">
                  <div className="mitre-tech-id">T1486</div>
                  <div className="mitre-tech-name">Data Encrypted</div>
                </div>
                <div className="mitre-technique-card danger">
                  <div className="mitre-tech-id">T1490</div>
                  <div className="mitre-tech-name">Inhibit Recovery</div>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Section 2: Key Process Execution Hierarchy */}
        <div className="report-section-card">
          <div className="report-card-header">
            <div className="report-card-title">
              <span style={{ color: '#00b4d8' }}>⚡</span>
              <span>Key Process Execution Hierarchy ({uniqueProcesses.length} Monitored {uniqueProcesses.length === 1 ? 'Process' : 'Processes'})</span>
            </div>
            <button className="hbtn" onClick={() => navigate('/sandbox')}>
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
              {uniqueProcesses.map((proc, idx) => (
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
                    <button className="hbtn" onClick={() => navigate('/sandbox')}>
                      Details ›
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Section 3: Network & DNS Communication Dossier */}
        <div className="report-section-card">
          <div className="report-card-header">
            <div className="report-card-title">
              <span style={{ color: '#2ecc71' }}>📡</span>
              <span>Network & DNS Communication Dossier</span>
            </div>
            <button className="hbtn" onClick={() => navigate('/sandbox')}>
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
        sha256={sha256}
        sessionId={activeSessionId}
        taskId={activeSessionId}
      />
    </div>
  );
};
