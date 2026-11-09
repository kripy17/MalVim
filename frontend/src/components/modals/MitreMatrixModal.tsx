import React, { useState, useEffect } from 'react';
import { createPortal } from 'react-dom';
import { useTelemetryContext } from '../../context/TelemetryContext';

export interface MitreMatrixModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const MitreMatrixModal: React.FC<MitreMatrixModalProps> = ({ isOpen, onClose }) => {
  const { session } = useTelemetryContext();
  const sampleName = session.sample?.name || 'Sample';
  const [selectedTech, setSelectedTech] = useState('T1059.001');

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

  const tactics = [
    {
      name: 'Initial Access',
      count: 0,
      techniques: [
        { id: 'T1566', name: 'Phishing', sev: 'clean' },
        { id: 'T1189', name: 'Drive-by Compromise', sev: 'clean' },
      ],
    },
    {
      name: 'Execution',
      count: 2,
      techniques: [
        { id: 'T1059.001', name: 'PowerShell', sev: 'danger' },
        { id: 'T1059.003', name: 'Windows Command Shell', sev: 'warning' },
      ],
    },
    {
      name: 'Persistence',
      count: 2,
      techniques: [
        { id: 'T1053.005', name: 'Scheduled Task', sev: 'warning' },
        { id: 'T1547.001', name: 'Registry Run Keys', sev: 'danger' },
      ],
    },
    {
      name: 'Privilege Escalation',
      count: 1,
      techniques: [{ id: 'T1548.002', name: 'Bypass UAC', sev: 'danger' }],
    },
    {
      name: 'Defense Evasion',
      count: 3,
      techniques: [
        { id: 'T1562.001', name: 'Disable Security Tools', sev: 'danger' },
        { id: 'T1070.004', name: 'File Deletion', sev: 'danger' },
        { id: 'T1112', name: 'Modify Registry', sev: 'warning' },
      ],
    },
    {
      name: 'Credential Access',
      count: 1,
      techniques: [{ id: 'T1003', name: 'OS Credential Dumping', sev: 'warning' }],
    },
    {
      name: 'Discovery',
      count: 2,
      techniques: [
        { id: 'T1082', name: 'System Info Discovery', sev: 'warning' },
        { id: 'T1012', name: 'Query Registry', sev: 'clean' },
      ],
    },
    {
      name: 'Lateral Movement',
      count: 0,
      techniques: [{ id: 'T1021.002', name: 'SMB/Windows Admin Shares', sev: 'clean' }],
    },
    {
      name: 'Collection',
      count: 0,
      techniques: [{ id: 'T1005', name: 'Data from Local System', sev: 'clean' }],
    },
    {
      name: 'Command & Control',
      count: 1,
      techniques: [{ id: 'T1071.001', name: 'Web Protocols', sev: 'danger' }],
    },
    {
      name: 'Exfiltration',
      count: 0,
      techniques: [{ id: 'T1041', name: 'Exfiltration Over C2 Channel', sev: 'clean' }],
    },
    {
      name: 'Impact',
      count: 2,
      techniques: [
        { id: 'T1486', name: 'Data Encrypted for Impact', sev: 'danger' },
        { id: 'T1490', name: 'Inhibit System Recovery', sev: 'danger' },
      ],
    },
  ];

  const techniqueDetails: Record<string, {
    name: string;
    desc: string;
    cmd: string;
    severity: string;
    confidence: string;
    pid: string;
    events: string;
  }> = {
    'T1059.001': {
      name: 'Command and Scripting Interpreter: PowerShell',
      desc: 'Adversaries may abuse PowerShell commands and scripts for execution. PowerShell is a powerful interactive command-line interface and scripting language included in Windows.',
      cmd: 'PID 7248: powershell.exe -enc VwByAGkAdABlAC0ASABvAHMAdAAgACIAVABlAHMAdAAiAA== -ExecutionPolicy Bypass',
      severity: 'MALICIOUS',
      confidence: '100% (High)',
      pid: '7248',
      events: '4 API calls',
    },
    'T1059.003': {
      name: 'Command and Scripting Interpreter: Windows Command Shell',
      desc: 'Adversaries may abuse the Windows command shell for execution to execute single commands or run batch scripts.',
      cmd: 'PID 2288: cmd.exe /c "schtasks /create /tn "MaliciousUpdate" /tr C:\\Users\\Admin\\sample.exe"',
      severity: 'SUSPICIOUS',
      confidence: '95% (High)',
      pid: '2288',
      events: '2 API calls',
    },
    'T1053.005': {
      name: 'Scheduled Task/Job: Scheduled Task',
      desc: 'Adversaries may abuse task scheduling functionality to facilitate initial or recurring execution of malicious code.',
      cmd: 'PID 2288: schtasks.exe /create /tn "MaliciousUpdate" /sc ONLOGON',
      severity: 'SUSPICIOUS',
      confidence: '90%',
      pid: '2288',
      events: '3 API calls',
    },
    'T1547.001': {
      name: 'Boot or Logon Autostart Execution: Registry Run Keys',
      desc: 'Adversaries may achieve persistence by adding a program to a run key in the Windows Registry so it executes whenever a user logs in.',
      cmd: 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\MalwareAutoRun = C:\\Users\\Admin\\AppData\\Local\\Temp\\sample.exe',
      severity: 'MALICIOUS',
      confidence: '100%',
      pid: '7540',
      events: '1 Registry Write',
    },
    'T1548.002': {
      name: 'Abuse Elevation Control Mechanism: Bypass UAC',
      desc: 'Adversaries may bypass User Account Control (UAC) mechanisms to elevate process privileges without prompting the user.',
      cmd: 'Elevation token acquired via Mocking trusted directories in System32',
      severity: 'MALICIOUS',
      confidence: '95%',
      pid: '7540',
      events: '2 Token Adjustments',
    },
    'T1562.001': {
      name: 'Impair Defenses: Disable Security Tools',
      desc: 'Adversaries may modify system security mechanisms to avoid detection of their presence.',
      cmd: 'Set-MpPreference -DisableRealtimeMonitoring $true',
      severity: 'MALICIOUS',
      confidence: '100%',
      pid: '7248',
      events: '3 Registry writes',
    },
    'T1070.004': {
      name: 'Indicator Removal: File Deletion',
      desc: 'Adversaries may delete files left behind by the actions of their software to clean up and avoid forensic discovery.',
      cmd: 'del /f /q C:\\Users\\Admin\\AppData\\Local\\Temp\\stager.bat',
      severity: 'MALICIOUS',
      confidence: '90%',
      pid: '2288',
      events: '1 File Delete',
    },
    'T1112': {
      name: 'Modify Registry',
      desc: 'Adversaries may interact with the Windows Registry to hide configuration information or alter system behavior.',
      cmd: 'RegSetValueExW HKCU\\Software\\MalwarePayload\\State = 0x01',
      severity: 'SUSPICIOUS',
      confidence: '85%',
      pid: '7540',
      events: '5 Registry writes',
    },
    'T1003': {
      name: 'OS Credential Dumping',
      desc: 'Adversaries may attempt to dump credentials from memory or storage to obtain account login and credential material.',
      cmd: 'Canary honeypot credential file accessed in %USERPROFILE%\\.aws\\credentials',
      severity: 'SUSPICIOUS',
      confidence: '90%',
      pid: '7540',
      events: '1 File Read',
    },
    'T1082': {
      name: 'System Information Discovery',
      desc: 'An adversary may attempt to get detailed information about the operating system and hardware.',
      cmd: 'systeminfo.exe /fo csv',
      severity: 'SUSPICIOUS',
      confidence: '80%',
      pid: '7540',
      events: '4 System Queries',
    },
    'T1071.001': {
      name: 'Application Layer Protocol: Web Protocols',
      desc: 'Adversaries may communicate using application layer protocols (HTTP/HTTPS) to avoid detection with blending network traffic.',
      cmd: 'POST http://103.224.182.251/gate.php HTTP/1.1 (Payload length: 840 bytes)',
      severity: 'MALICIOUS',
      confidence: '100%',
      pid: '7540',
      events: '14 Socket Events',
    },
    'T1486': {
      name: 'Data Encrypted for Impact',
      desc: 'Adversaries may encrypt data on target systems or on large numbers of systems in a network to interrupt availability to system and network resources.',
      cmd: '1,420 files encrypted with AES-256-CBC, appending .locked extension',
      severity: 'MALICIOUS',
      confidence: '100%',
      pid: '7540',
      events: '1,420 File Writes',
    },
    'T1490': {
      name: 'Inhibit System Recovery',
      desc: 'Adversaries may delete or remove built-in data and turn off services designed to aid in the recovery of a corrupted system to prevent recovery from ransomware.',
      cmd: 'vssadmin.exe delete shadows /all /quiet',
      severity: 'MALICIOUS',
      confidence: '100%',
      pid: '8120',
      events: '1 Process Execution',
    },
  };

  const currentDetail = techniqueDetails[selectedTech] || {
    name: `ATT&CK Technique ${selectedTech}`,
    desc: 'Observed technique mapped from telemetry stream and behavioral heuristics.',
    cmd: `Artifact associated with ${selectedTech}`,
    severity: 'SUSPICIOUS',
    confidence: '85%',
    pid: '7540',
    events: 'Recorded in telemetry',
  };

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="mitre-modal-title"
      className="fixed inset-0 bg-[#040c14]/85 backdrop-blur-sm flex items-center justify-center z-[1000] p-4 select-none animate-in fade-in duration-150"
      onClick={onClose}
    >
      <div
        className="w-full max-w-[1400px] h-[840px] max-h-[95vh] bg-[#081624] border border-[#14466b] rounded-lg shadow-2xl flex flex-col overflow-hidden font-mono"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="h-12 bg-[#071524] border-b border-[#143554] flex items-center justify-between px-5 text-sm font-bold text-white flex-shrink-0">
          <div className="flex items-center gap-2">
            <span className="text-[#e74c3c] text-base">🎯</span>
            <span id="mitre-modal-title">MITRE ATT&CK® Enterprise Matrix — {sampleName}</span>
            <span className="bg-[#e74c3c] text-white text-[10px] font-bold px-2 py-0.5 rounded ml-2">
              11 TECHNIQUES OBSERVED (12 TACTICS)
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

        <div className="flex-1 flex flex-col overflow-hidden">
          {/* Scrollable 12 Tactics Columns */}
          <div className="flex-1 flex gap-2 p-3 bg-[#06111d] overflow-x-auto min-h-0">
            {tactics.map((tac) => (
              <div
                key={tac.name}
                className="min-w-[160px] flex-1 bg-[#0a1b2d] border border-[#143554] rounded flex flex-col overflow-hidden"
              >
                <div className="bg-[#0f2842] p-2 border-b border-[#143554] text-[11px] font-bold text-[#cfddec] flex justify-between items-center flex-shrink-0">
                  <span className="truncate pr-1">{tac.name}</span>
                  <span className={`font-mono text-[10px] px-1 rounded ${tac.count > 0 ? 'bg-[#e74c3c]/20 text-[#e74c3c]' : 'text-slate-500'}`}>
                    {tac.count}
                  </span>
                </div>
                <div className="p-1.5 flex flex-col gap-1.5 overflow-y-auto flex-1">
                  {tac.techniques.map((tech) => (
                    <div
                      key={tech.id}
                      onClick={() => setSelectedTech(tech.id)}
                      className={`p-2 rounded bg-[#0d2238] border border-[#163e63] cursor-pointer text-[11px] transition-all ${
                        selectedTech === tech.id
                          ? 'border-[#00b4d8] shadow-[0_0_10px_rgba(0,180,216,0.3)] bg-[#143554]'
                          : 'hover:border-[#00b4d8]'
                      } ${
                        tech.sev === 'danger'
                          ? 'border-l-[3px] border-l-[#e74c3c]'
                          : tech.sev === 'warning'
                          ? 'border-l-[3px] border-l-[#f39c12]'
                          : 'border-l-[3px] border-l-[#557899] opacity-60'
                      }`}
                    >
                      <div className="font-mono text-[9.5px] text-[#799ab8]">{tech.id}</div>
                      <div className="font-semibold text-white leading-tight font-sans mt-0.5">{tech.name}</div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>

          {/* Selected Technique Details Pane */}
          <div className="h-56 bg-[#091a2b] border-t border-[#143554] flex p-4 gap-6 flex-shrink-0">
            <div className="flex-1 overflow-y-auto">
              <div className="flex items-center gap-2.5 mb-2">
                <span className="font-mono text-sm font-bold text-[#00b4d8]">{selectedTech}</span>
                <span className="text-sm font-bold text-white font-sans">{currentDetail.name}</span>
                <span
                  className={`text-[10px] font-bold px-2 py-0.5 rounded ${
                    currentDetail.severity === 'MALICIOUS'
                      ? 'bg-[#e74c3c] text-white'
                      : 'bg-[#f39c12] text-black'
                  }`}
                >
                  {currentDetail.severity}
                </span>
              </div>
              <p className="text-xs text-[#9bb7d4] leading-relaxed mb-3 font-sans">
                {currentDetail.desc}
              </p>
              <div className="text-[11px] font-bold text-[#cfddec] mb-1">OBSERVED ARTIFACT IN TASK:</div>
              <code className="block bg-[#06111d] border border-[#143554] rounded p-2 font-mono text-[11px] text-[#00b4d8] break-all select-all">
                {currentDetail.cmd}
              </code>
            </div>

            <div className="w-64 bg-[#071524] border border-[#143554] rounded p-3 flex flex-col justify-between flex-shrink-0">
              <div>
                <div className="text-[11px] font-bold text-[#799ab8] mb-2 uppercase">TECHNIQUE METRICS</div>
                <div className="text-xs text-[#cfddec] mb-1 font-sans">
                  Confidence: <span className="text-[#2ecc71] font-bold">{currentDetail.confidence}</span>
                </div>
                <div className="text-xs text-[#cfddec] mb-1 font-sans">
                  Executing PID: <span className="font-mono text-[#00b4d8]">{currentDetail.pid}</span>
                </div>
                <div className="text-xs text-[#cfddec] font-sans">
                  Events Triggered: <span className="font-bold text-white">{currentDetail.events}</span>
                </div>
              </div>
              <button
                onClick={() => navigator.clipboard?.writeText(selectedTech)}
                className="w-full bg-[#143554] hover:bg-[#00b4d8] hover:text-black border border-[#1c4a75] text-[#00b4d8] text-xs font-semibold py-1 rounded cursor-pointer transition-colors"
              >
                📋 Copy Technique IOC
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>,
    document.body
  );
};
