/**
 * OpenWare External Threat Intelligence 1-Click Pivot Providers.
 *
 * Generates verified external lookup URLs for hashes, IP addresses, domains,
 * and URLs across leading threat intelligence and open-source investigation portals:
 * VirusTotal, MalwareBazaar, ThreatFox, AlienVault OTX, Shodan, AbuseIPDB,
 * Censys, IPinfo, URLhaus, Cisco Talos, and WHOIS.
 */

export interface ThreatIntelPivot {
  name: string;
  url: string;
  category: 'reputation' | 'sandbox' | 'scanner' | 'whois' | 'dns';
  description: string;
}

export function getHashPivots(hash: string): ThreatIntelPivot[] {
  const clean = (hash || '').trim();
  if (!clean) return [];

  return [
    {
      name: 'VirusTotal',
      url: `https://www.virustotal.com/gui/file/${clean}`,
      category: 'scanner',
      description: 'Multi-engine antivirus scanner and behavioral reports',
    },
    {
      name: 'MalwareBazaar',
      url: `https://bazaar.abuse.ch/sample/${clean}/`,
      category: 'sandbox',
      description: 'Abuse.ch community malware sample repository',
    },
    {
      name: 'ThreatFox',
      url: `https://threatfox.abuse.ch/browse.php?search=hash:${clean}`,
      category: 'reputation',
      description: 'Abuse.ch indicator sharing platform for associated tags',
    },
    {
      name: 'AlienVault OTX',
      url: `https://otx.alienvault.com/indicator/file/${clean}`,
      category: 'reputation',
      description: 'Open Threat Exchange pulses and community sightings',
    },
  ];
}

export function getIpPivots(ip: string): ThreatIntelPivot[] {
  const clean = (ip || '').trim();
  if (!clean || clean === '127.0.0.1' || clean === '0.0.0.0' || clean === '::1') return [];

  return [
    {
      name: 'Shodan',
      url: `https://www.shodan.io/host/${clean}`,
      category: 'scanner',
      description: 'Internet-wide open port, banner, and service intelligence',
    },
    {
      name: 'AbuseIPDB',
      url: `https://www.abuseipdb.com/check/${clean}`,
      category: 'reputation',
      description: 'Crowdsourced IP abuse confidence score and attack history',
    },
    {
      name: 'Censys',
      url: `https://search.censys.io/hosts/${clean}`,
      category: 'scanner',
      description: 'Certificate and protocol handshake footprinting',
    },
    {
      name: 'IPinfo',
      url: `https://ipinfo.io/${clean}`,
      category: 'whois',
      description: 'Geolocation, ASN, and ISP network ownership',
    },
    {
      name: 'VirusTotal',
      url: `https://www.virustotal.com/gui/ip-address/${clean}`,
      category: 'reputation',
      description: 'VirusTotal passive DNS and communicating files',
    },
  ];
}

export function getDomainPivots(domain: string): ThreatIntelPivot[] {
  const clean = (domain || '').trim().toLowerCase();
  if (!clean || clean === 'localhost') return [];

  return [
    {
      name: 'URLhaus',
      url: `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(clean)}`,
      category: 'reputation',
      description: 'Abuse.ch database of malware distribution sites',
    },
    {
      name: 'Cisco Talos',
      url: `https://talosintelligence.com/reputation_center/lookup?search=${encodeURIComponent(clean)}`,
      category: 'reputation',
      description: 'Talos web reputation, categorization, and blocklists',
    },
    {
      name: 'VirusTotal',
      url: `https://www.virustotal.com/gui/domain/${clean}`,
      category: 'reputation',
      description: 'VirusTotal domain WHOIS, resolutions, and threat score',
    },
    {
      name: 'WHOIS',
      url: `https://www.whois.com/whois/${clean}`,
      category: 'whois',
      description: 'Domain registrar, nameservers, and registration dates',
    },
  ];
}

export function getUrlPivots(url: string): ThreatIntelPivot[] {
  const clean = (url || '').trim();
  if (!clean) return [];

  // VirusTotal uses base64 URL identifier without padding
  let vtId = '';
  try {
    vtId = btoa(clean).replace(/=/g, '');
  } catch {
    vtId = '';
  }

  const pivots: ThreatIntelPivot[] = [
    {
      name: 'URLhaus',
      url: `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(clean)}`,
      category: 'reputation',
      description: 'Abuse.ch database of active malicious URLs',
    },
  ];

  if (vtId) {
    pivots.push({
      name: 'VirusTotal',
      url: `https://www.virustotal.com/gui/url/${vtId}`,
      category: 'scanner',
      description: 'Scan URL across multi-engine web reputation filters',
    });
  }

  return pivots;
}

export function getPivotsForIndicator(
  type: 'hash' | 'ip' | 'domain' | 'url',
  value: string
): ThreatIntelPivot[] {
  switch (type) {
    case 'hash':
      return getHashPivots(value);
    case 'ip':
      return getIpPivots(value);
    case 'domain':
      return getDomainPivots(value);
    case 'url':
      return getUrlPivots(value);
    default:
      return [];
  }
}
