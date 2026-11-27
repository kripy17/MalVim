/**
 * OpenWare Defang and SOC Ticket Utility
 *
 * Provides defanging / refanging for IOCs (URLs, IPs, domains) to safely
 * share malicious indicators in tickets and incident response communication channels,
 * plus standardized SOC Ticket Markdown generator.
 */

export function defangUrl(url: string): string {
  if (!url) return '';
  return url
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^ftp:\/\//i, 'fxp://')
    .replace(/\./g, '[.]');
}

export function defangIp(ip: string): string {
  if (!ip) return '';
  return ip.replace(/\./g, '[.]');
}

export function defangIndicator(indicator: string): string {
  if (!indicator) return '';
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?$/.test(indicator)) {
    return defangIp(indicator);
  }
  return defangUrl(indicator);
}

export function refangUrl(url: string): string {
  if (!url) return '';
  return url
    .replace(/\[\.\]/g, '.')
    .replace(/^hxxps:\/\//i, 'https://')
    .replace(/^hxxp:\/\//i, 'http://')
    .replace(/^fxp:\/\//i, 'ftp://');
}

export interface SocTicketData {
  sessionId?: string;
  target?: string;
  profile?: string;
  verdict?: string;
  threatScore?: number;
  sha256?: string;
  md5?: string;
  c2Endpoints?: string[];
  mitreTechniques?: string[];
  dnsQueries?: string[];
  droppedFiles?: string[];
  recommendation?: string;
}

export function generateSocTicketMarkdown(data: SocTicketData, defang: boolean = true): string {
  const timestamp = new Date().toISOString();
  const verdict = data.verdict || (data.threatScore && data.threatScore > 70 ? 'MALICIOUS' : data.threatScore && data.threatScore > 30 ? 'SUSPICIOUS' : 'BENIGN');
  const score = data.threatScore ?? 0;
  const formatUrl = (u: string) => (defang ? defangUrl(u) : u);

  const c2List = (data.c2Endpoints && data.c2Endpoints.length > 0)
    ? data.c2Endpoints.map(c2 => `- \`${formatUrl(c2)}\``).join('\n')
    : '_None observed_';

  const dnsList = (data.dnsQueries && data.dnsQueries.length > 0)
    ? data.dnsQueries.map(d => `- \`${formatUrl(d)}\``).join('\n')
    : '_None observed_';

  const mitreList = (data.mitreTechniques && data.mitreTechniques.length > 0)
    ? data.mitreTechniques.map(m => `- ${m}`).join('\n')
    : '_None mapped_';

  const droppedList = (data.droppedFiles && data.droppedFiles.length > 0)
    ? data.droppedFiles.map(f => `- \`${f}\``).join('\n')
    : '_None observed_';

  return `### 🚨 MalVim Incident Triage Report: ${data.target || 'Unknown Target'}

**Timestamp**: \`${timestamp}\`  
**Session ID**: \`${data.sessionId || 'N/A'}\`  
**Verdict**: **${verdict.toUpperCase()}** (Threat Score: **${score}/100**)  
**Environment**: \`${data.profile || 'Default Sandbox'}\`  

---

#### 📌 Target Identifiers & Hashes
- **Target / Filename**: \`${data.target || 'N/A'}\`
- **SHA-256**: \`${data.sha256 || 'N/A'}\`
${data.md5 ? `- **MD5**: \`${data.md5}\`\n` : ''}

---

#### 🌐 Network & C2 Indicators ${defang ? '(Defanged)' : ''}
${c2List}

**DNS Queries ${defang ? '(Defanged)' : ''}**:
${dnsList}

---

#### 🛡️ MITRE ATT&CK Matrix
${mitreList}

---

#### 📂 Dropped Artifacts
${droppedList}

---

#### ⚡ Recommended SOC Actions
${data.recommendation || (score > 70 
  ? '- **P0 Isolation**: Quarantine host and block all defanged C2 endpoints at perimeter firewall/proxy.\n- **Hunt**: Query EDR for SHA-256 hash across fleet.\n- **Credential Revocation**: Reset active sessions on affected endpoint.' 
  : '- **Monitor**: Review sandbox telemetry and correlate with SIEM logs.\n- **Verify**: Inspect unencrypted payload strings and persistence keys.')}
`;
}

export function generateSocTicketJira(data: SocTicketData, defang: boolean = true): string {
  const timestamp = new Date().toISOString();
  const verdict = data.verdict || (data.threatScore && data.threatScore > 70 ? 'MALICIOUS' : data.threatScore && data.threatScore > 30 ? 'SUSPICIOUS' : 'BENIGN');
  const score = data.threatScore ?? 0;
  const scoreColor = score >= 70 ? 'red' : score >= 30 ? 'orange' : 'green';
  const formatUrl = (u: string) => (defang ? defangUrl(u) : u);

  let out = `h1. [OpenWare Incident] Detonation Analysis: ${data.target || 'Unknown Target'}\n\n`;
  out += `*Session ID:* {{${data.sessionId || 'N/A'}}}\n`;
  out += `*Analysis Time:* ${timestamp}\n`;
  out += `*Verdict:* *{color:${scoreColor}}${verdict} (${score}/100){color}*\n`;
  out += `*Guest OS:* ${data.profile || 'linux_alpine'}\n\n`;

  out += `h2. File Hashes\n`;
  out += `||Algorithm||Hash||\n`;
  if (data.sha256) out += `|SHA-256|{{${data.sha256}}}|\n`;
  if (data.md5) out += `|MD5|{{${data.md5}}}|\n\n`;

  if (data.c2Endpoints && data.c2Endpoints.length > 0) {
    out += `h2. C2 & Network Sinks\n`;
    data.c2Endpoints.forEach((c2) => {
      out += `* {{${formatUrl(c2)}}}\n`;
    });
    out += `\n`;
  }

  if (data.dnsQueries && data.dnsQueries.length > 0) {
    out += `h2. DNS Queries\n`;
    data.dnsQueries.forEach((d) => {
      out += `* {{${formatUrl(d)}}}\n`;
    });
    out += `\n`;
  }

  if (data.mitreTechniques && data.mitreTechniques.length > 0) {
    out += `h2. MITRE ATT&CK Techniques\n`;
    data.mitreTechniques.forEach((t) => {
      out += `* *${t}*\n`;
    });
    out += `\n`;
  }

  out += `h2. Analyst Action Items\n`;
  out += `# Block identified C2 indicators on perimeter firewalls & proxy.\n`;
  out += `# Quarantine endpoint and purge matched persistence mechanisms.\n`;
  out += `# Dispatch detection rules to SIEM/EDR cluster.\n`;

  return out;
}

export function generateSocTicketServiceNow(data: SocTicketData, defang: boolean = true): string {
  const timestamp = new Date().toISOString();
  const verdict = data.verdict || (data.threatScore && data.threatScore > 70 ? 'MALICIOUS' : data.threatScore && data.threatScore > 30 ? 'SUSPICIOUS' : 'BENIGN');
  const score = data.threatScore ?? 0;
  const formatUrl = (u: string) => (defang ? defangUrl(u) : u);

  let out = `=== OPENWARE SECURITY INCIDENT WORK NOTE ===\n`;
  out += `TARGET SAMPLE   : ${data.target || 'Unknown'}\n`;
  out += `SESSION ID      : ${data.sessionId || 'N/A'}\n`;
  out += `ANALYSIS TIME   : ${timestamp}\n`;
  out += `THREAT VERDICT  : ${verdict} [Threat Score: ${score}/100]\n`;
  out += `ENVIRONMENT     : ${data.profile || 'MicroVM Sandbox'}\n`;
  out += `--------------------------------------------------------\n`;
  out += `FORENSIC IDENTIFIERS:\n`;
  if (data.sha256) out += `  SHA256 : ${data.sha256}\n`;
  if (data.md5)    out += `  MD5    : ${data.md5}\n`;
  out += `\n`;

  if (data.c2Endpoints && data.c2Endpoints.length > 0) {
    out += `NETWORK SINKHOLES / C2 ${defang ? '(DEFANGED)' : ''}:\n`;
    data.c2Endpoints.forEach((c2) => {
      out += `  [!] ${formatUrl(c2)}\n`;
    });
    out += `\n`;
  }

  if (data.dnsQueries && data.dnsQueries.length > 0) {
    out += `OBSERVED DNS QUERIES ${defang ? '(DEFANGED)' : ''}:\n`;
    data.dnsQueries.forEach((d) => {
      out += `  [*] ${formatUrl(d)}\n`;
    });
    out += `\n`;
  }

  if (data.mitreTechniques && data.mitreTechniques.length > 0) {
    out += `OBSERVED MITRE ATT&CK TECHNIQUES:\n`;
    data.mitreTechniques.forEach((t) => {
      out += `  [*] ${t}\n`;
    });
    out += `\n`;
  }

  out += `INCIDENT TRIAGE CHECKLIST:\n`;
  out += `  [ ] Sinkhole malicious domains at DNS resolver\n`;
  out += `  [ ] Terminate rogue child processes across fleet\n`;
  out += `  [ ] Deploy auto-synthesized YARA / Sigma detection signatures\n`;
  out += `========================================================\n`;

  return out;
}
