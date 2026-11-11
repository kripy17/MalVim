import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useTelemetryContext } from '../context/TelemetryContext';

export const WelcomeView: React.FC = () => {
  const navigate = useNavigate();
  const { setShowDetonateModal, setDetonateModalInitialTab } = useTelemetryContext();
  const [vaultCount, setVaultCount] = useState<number | null>(null);

  useEffect(() => {
    fetch('/api/v1/vault/stats')
      .then((res) => res.json())
      .then((data) => {
        if (data && typeof data.total_detonations === 'number') {
          setVaultCount(data.total_detonations);
        }
      })
      .catch(() => setVaultCount(0));
  }, []);

  const handleLaunchFile = () => {
    setDetonateModalInitialTab('file');
    setShowDetonateModal(true);
  };

  const handleLaunchUrl = () => {
    setDetonateModalInitialTab('url');
    setShowDetonateModal(true);
  };

  return (
    <div className="welcome-screen flex-1 overflow-y-auto flex flex-col items-center justify-center min-h-screen py-10 select-none">
      <div className="welcome-center-box max-w-[1120px] w-full flex flex-col items-center gap-7">
        {/* Header */}
        <div className="welcome-header text-center">
          <h1>Start your analysis</h1>
          <p>
            Autonomous Hypervisor Malware Analysis Workbench · Fully Air-Gapped Local MicroVM Execution · Zero External Leaks.
          </p>
        </div>

        {/* 3 Detonation Cards */}
        <div className="w-full">
          <div className="section-label-row">
            <div className="section-label-left">Deep interactive investigation in full environment</div>
            <div className="section-label-right">
              Safebrowsing <span className="beta-badge-gold">beta</span>
            </div>
          </div>

          <div className="action-cards-grid">
            <div className="ar-action-card" onClick={handleLaunchFile}>
              <div className="card-icon-wrap">
                <svg width="46" height="46" viewBox="0 0 24 24" fill="none" stroke="#00b0f0" strokeWidth="1.6">
                  <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                  <polyline points="14 2 14 8 20 8" />
                  <polyline points="12 18 12 12" />
                  <polyline points="9 15 12 12 15 15" />
                </svg>
              </div>
              <div className="card-title">Submit File / Email</div>
              <div className="card-desc">Detonate an object to observe its malicious activity</div>
            </div>

            <div className="ar-action-card" onClick={handleLaunchUrl}>
              <div className="card-icon-wrap">
                <svg width="46" height="46" viewBox="0 0 24 24" fill="none" stroke="#00b0f0" strokeWidth="1.8">
                  <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" />
                  <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" />
                </svg>
              </div>
              <div className="card-title">Submit URL</div>
              <div className="card-desc">Investigate malicious and phishing activity and inspect downloaded files</div>
            </div>

            <div className="ar-action-card gold-border" onClick={handleLaunchUrl}>
              <div className="card-icon-wrap">
                <svg width="50" height="50" viewBox="0 0 48 48" fill="none" stroke="#3bc8f4" strokeWidth="1.8">
                  <circle cx="21" cy="21" r="14" stroke="#3bc8f4" strokeWidth="1.8" />
                  <ellipse cx="21" cy="21" rx="7" ry="14" stroke="#3bc8f4" strokeWidth="1.8" />
                  <line x1="7" y1="21" x2="35" y2="21" stroke="#3bc8f4" strokeWidth="1.8" />
                  <circle cx="33" cy="33" r="8" stroke="#3bc8f4" strokeWidth="2.2" fill="#0d243a" />
                  <line x1="39" y1="39" x2="45" y2="45" stroke="#3bc8f4" strokeWidth="2.5" strokeLinecap="round" />
                </svg>
              </div>
              <div className="card-title">Check Suspicious Links</div>
              <div className="card-desc">Open any URL to verify its content fast and easily</div>
            </div>
          </div>
        </div>

        {/* 2 Local Engine Cards */}
        <div className="w-full">
          <div className="soc-header-label">OpenWare Autonomous Local Engine Modules</div>
          <div className="soc-cards-grid">
            <div className="soc-card" onClick={() => navigate('/vault')} style={{ cursor: 'pointer' }}>
              <div className="soc-card-title">
                <span style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <span style={{ color: '#2ecc71', fontWeight: 800 }}>🗄️</span> Threat Vault Repository
                </span>
                <span
                  style={{
                    fontFamily: 'var(--font-mono)',
                    fontSize: '10px',
                    color: '#2ecc71',
                    background: 'rgba(46,204,113,0.15)',
                    padding: '2px 6px',
                    borderRadius: '3px',
                  }}
                >
                  {vaultCount !== null ? vaultCount : '—'} Detonations
                </span>
              </div>
              <div className="soc-card-desc">
                Local SQLite-backed archive of detonated samples, MITRE ATT&CK coverage, and extracted IOCs with zero cloud leaks.
              </div>
            </div>

            <div className="soc-card" onClick={() => navigate('/tools/cyberchef')} style={{ cursor: 'pointer' }}>
              <div className="soc-card-title">
                <span style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <span style={{ color: 'var(--ar-cyan)' }}>🔪</span> CyberChef Deobfuscation Studio
                </span>
                <span
                  style={{
                    fontFamily: 'var(--font-mono)',
                    fontSize: '10px',
                    color: 'var(--ar-cyan)',
                    background: 'rgba(0,180,216,0.15)',
                    padding: '2px 6px',
                    borderRadius: '3px',
                  }}
                >
                  Embedded Engine
                </span>
              </div>
              <div className="soc-card-desc">
                Interactive recipe pipeline for unpacking Base64 download cradles, XOR strings, regex extraction, and payload dumping.
              </div>
            </div>
          </div>
        </div>

        {/* Clean 1-line footer */}
        <div className="welcome-footer-bar w-full flex items-center justify-between text-xs text-slate-400 font-mono pt-2 border-t border-[#143554]/50">
          <div className="flex items-center gap-3">
            <span className="flex items-center gap-1.5">
              <span className="text-[#2ecc71]">●</span> Local Engine: <strong className="text-white">KVM Accelerated</strong>
            </span>
            <span className="text-[#557899]">|</span>
            <span>
              Database: <strong className="text-[#00b4d8]">SQLite (vault.db)</strong>
            </span>
            <span className="text-[#557899]">|</span>
            <span className="text-[#2ecc71]">Zero Cloud Leaks · 100% Air-Gapped MicroVM</span>
          </div>
          <div className="text-[11px] text-slate-500">
            OpenWare v0.1-pro · Clean-Room MIT
          </div>
        </div>
      </div>
    </div>
  );
};
