import React from 'react';

interface WelcomeDashboardProps {
  onSubmitFile?: () => void;
  onSubmitUrl?: () => void;
  onCheckSuspiciousLinks?: () => void;
}

export const WelcomeDashboard: React.FC<WelcomeDashboardProps> = ({
  onSubmitFile,
  onSubmitUrl,
  onCheckSuspiciousLinks,
}) => {
  return (
    <div className="flex-1 overflow-y-auto p-[48px_60px] flex flex-col relative bg-[#081c29]">
      {/* Background radial highlight & subtle coordinate grid */}
      <div 
        className="absolute inset-0 pointer-events-none opacity-40"
        style={{
          backgroundImage: `
            radial-gradient(circle at 75% 40%, rgba(20, 158, 245, 0.15) 0%, transparent 60%),
            linear-gradient(rgba(255,255,255,0.02) 1px, transparent 1px),
            linear-gradient(90deg, rgba(255,255,255,0.02) 1px, transparent 1px)
          `,
          backgroundSize: '100% 100%, 48px 48px, 48px 48px',
        }}
      />

      {/* Header */}
      <div className="mb-[36px] relative z-10">
        <h1 className="text-[26px] font-semibold text-white mb-2">Start your analysis</h1>
        <p className="text-[14px] text-[#8eaecd] max-w-[650px] leading-relaxed">
          Interact with cyber threats inside Windows, Linux, macOS, and Android VMs to trigger full attack execution.
        </p>
      </div>

      {/* Section 1: Main Sandbox Actions */}
      <div className="mb-3 text-[13px] font-semibold text-[#c0def5] relative z-10">
        Deep interactive investigation in full environment
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-5 mb-10 w-full max-w-[960px] relative z-10">
        {/* Card 1: Submit File / Email */}
        <div
          onClick={onSubmitFile}
          className="bg-gradient-to-b from-[#092c47] to-[#061e31] border border-[#149ef5] hover:border-[#3bc8f4] hover:-translate-y-1 rounded-lg p-[36px_24px] flex flex-col items-center text-center cursor-pointer transition-all shadow-lg hover:shadow-[#149ef5]/10"
        >
          <div className="w-16 h-16 mb-5 flex items-center justify-center text-[#3bc8f4]">
            <svg className="w-12 h-12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
              <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
              <polyline points="14 2 14 8 20 8"></polyline>
              <line x1="12" y1="18" x2="12" y2="12"></line>
              <line x1="9" y1="15" x2="12" y2="12"></line>
              <line x1="15" y1="15" x2="12" y2="12"></line>
            </svg>
          </div>
          <h2 className="text-[17px] font-semibold text-white mb-2">Submit File / Email</h2>
          <p className="text-[12px] text-[#8eaecd] leading-relaxed">Detonate an object to observe its malicious activity</p>
        </div>

        {/* Card 2: Submit URL */}
        <div
          onClick={onSubmitUrl}
          className="bg-gradient-to-b from-[#092c47] to-[#061e31] border border-[#149ef5] hover:border-[#3bc8f4] hover:-translate-y-1 rounded-lg p-[36px_24px] flex flex-col items-center text-center cursor-pointer transition-all shadow-lg hover:shadow-[#149ef5]/10"
        >
          <div className="w-16 h-16 mb-5 flex items-center justify-center text-[#3bc8f4]">
            <svg className="w-12 h-12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
              <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path>
              <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path>
            </svg>
          </div>
          <h2 className="text-[17px] font-semibold text-white mb-2">Submit URL</h2>
          <p className="text-[12px] text-[#8eaecd] leading-relaxed">Investigate malicious and phishing activity and inspect downloaded files</p>
        </div>

        {/* Card 3: Check Suspicious Links (Safebrowsing Beta) */}
        <div
          onClick={onCheckSuspiciousLinks}
          className="relative bg-gradient-to-b from-[#0a2638] to-[#081d2c] border border-[#f0c35b] hover:border-[#ffd269] hover:-translate-y-1 rounded-lg p-[36px_24px] flex flex-col items-center text-center cursor-pointer transition-all shadow-lg hover:shadow-[#f0c35b]/10"
        >
          <span className="absolute -top-[10px] right-4 bg-[#e5a824] text-black text-[10px] font-extrabold px-2 py-[2px] rounded-[3px] uppercase tracking-wider">
            Beta
          </span>
          <div className="w-16 h-16 mb-5 flex items-center justify-center text-[#e5a824]">
            <svg className="w-12 h-12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
              <circle cx="12" cy="12" r="10"></circle>
              <line x1="2" y1="12" x2="22" y2="12"></line>
              <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path>
            </svg>
          </div>
          <h2 className="text-[17px] font-semibold text-white mb-2">Check Suspicious Links</h2>
          <p className="text-[12px] text-[#8eaecd] leading-relaxed">Open any URL to verify its content fast and easily</p>
        </div>
      </div>

      {/* Section 2: Local Engine Capabilities */}
      <div className="mb-3 text-[13px] font-semibold text-[#c0def5] relative z-10">
        OpenWare Autonomous Local Engine Modules
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 w-full max-w-[700px] relative z-10">
        <div className="bg-[#09253a] hover:bg-[#0d324d] border border-[#134267] hover:border-[#21618a] rounded-md p-4 cursor-pointer transition-colors">
          <div className="flex items-center justify-between text-white text-[14px] font-semibold mb-2">
            <span className="flex items-center gap-2">
              <span className="text-[#2ecc71]">🗄️</span> Threat Vault Repository
            </span>
            <span className="text-[10px] font-mono text-[#2ecc71] bg-[#2ecc71]/15 px-2 py-0.5 rounded">42 Detonations</span>
          </div>
          <p className="text-[12px] text-[#8eaecd] leading-relaxed">
            Local SQLite-backed archive of detonated samples, MITRE ATT&CK coverage, and extracted IOCs with zero cloud leaks.
          </p>
        </div>

        <div className="bg-[#09253a] hover:bg-[#0d324d] border border-[#134267] hover:border-[#21618a] rounded-md p-4 cursor-pointer transition-colors">
          <div className="flex items-center justify-between text-white text-[14px] font-semibold mb-2">
            <span className="flex items-center gap-2">
              <span className="text-[#00b4d8]">🔪</span> CyberChef Deobfuscation Studio
            </span>
            <span className="text-[10px] font-mono text-[#00b4d8] bg-[#00b4d8]/15 px-2 py-0.5 rounded">Embedded Engine</span>
          </div>
          <p className="text-[12px] text-[#8eaecd] leading-relaxed">
            Interactive recipe pipeline for unpacking Base64 download cradles, XOR strings, regex extraction, and payload dumping.
          </p>
        </div>
      </div>

      {/* Footer Status Bar */}
      <footer className="absolute bottom-0 left-0 right-0 h-9 bg-[#05141e] border-t border-[#002242] flex items-center justify-end px-6 gap-4 text-[12px] text-[#8eaecd]">
        <span>
          Your current status <span className="bg-[#0077aa] text-white px-2 py-0.5 rounded text-[11px] font-semibold ml-1">Guest</span>
        </span>
        <span>Access Period: <strong className="text-white">unlimited</strong> 👍</span>
      </footer>
    </div>
  );
};
