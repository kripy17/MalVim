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

export function generateSocTicketMarkdown(data: SocTicketData): string {
  const timestamp = new Date().toISOString();
  const verdict = data.verdict || (data.threatScore && data.threatScore > 70 ? 'MALICIOUS' : data.threatScore && data.threatScore > 30 ? 'SUSPICIOUS' : 'BENIGN');
  const score = data.threatScore ?? 0;
  const c2List = (data.c2Endpoints && data.c2Endpoints.length > 0)
    ? data.c2Endpoints.map(c2 => `- \`${defangUrl(c2)}\``).join('\n')
    : '_None observed_';

  const dnsList = (data.dnsQueries && data.dnsQueries.length > 0)
    ? data.dnsQueries.map(d => `- \`${defangUrl(d)}\``).join('\n')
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

#### 🌐 Network & C2 Indicators (Defanged)
${c2List}

**DNS Queries (Defanged)**:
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
