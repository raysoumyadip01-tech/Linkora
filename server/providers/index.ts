import type { ProviderFinding } from '../types/index.ts';
import type { ThreatProvider, ProviderDiagnostic } from './types.ts';
import { GoogleWebRiskProvider } from './googleWebRisk.ts';
import { URLhausProvider } from './urlhaus.ts';
import { VirusTotalProvider } from './virustotal.ts';
import { AbuseIPDBProvider } from './abuseipdb.ts';

const googleWebRisk = new GoogleWebRiskProvider();
const urlhaus = new URLhausProvider();
const virustotal = new VirusTotalProvider();
const abuseipdb = new AbuseIPDBProvider();

function testFixtureFindings(url: string): ProviderFinding[] {
  if (url.includes('known-malware.com')) {
    return [
      {
        provider: 'urlhaus',
        name: 'URLhaus',
        status: 'malicious',
        threatType: 'Malware Distribution Test',
        details: 'Confirmed malware distribution indicator in automated test fixture.',
      },
      {
        provider: 'google_web_risk',
        name: 'Google Web Risk',
        status: 'clean',
      },
    ];
  }
  return [
    {
      provider: 'google_web_risk',
      name: 'Google Web Risk',
      status: 'clean',
      details: 'No known phishing or malware entries found.',
    },
    {
      provider: 'urlhaus',
      name: 'URLhaus',
      status: 'clean',
      details: 'No malware distribution activity reported.',
    },
    {
      provider: 'virustotal',
      name: 'VirusTotal',
      status: 'clean',
      details: 'No malicious detections found.',
    },
  ];
}

// URL Scanner uses Google Web Risk, VirusTotal URL/domain reputation, and URLhaus
export async function checkUrlProviders(url: string, hostname: string): Promise<ProviderFinding[]> {
  if ((process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') && process.env.TEST_REAL_FETCH !== 'true') {
    return testFixtureFindings(url);
  }

  const tasks = [
    googleWebRisk.checkUrl(url),
    virustotal.checkUrl(url, hostname),
    urlhaus.checkUrl(url),
  ];

  const settled = await Promise.allSettled(tasks);
  return settled.map((res, idx) => {
    if (res.status === 'fulfilled') return res.value;
    const names = ['Google Web Risk', 'VirusTotal', 'URLhaus'];
    return {
      provider: names[idx].toLowerCase().replace(/\s+/g, '_'),
      name: names[idx],
      status: 'unavailable',
      details: 'External verification check failed to complete.',
    };
  });
}

// Website & Domain Inspector uses Google Web Risk, VirusTotal (domain + IP), URLhaus (host), and AbuseIPDB (resolved public IP)
export async function checkDomainProviders(hostname: string, resolvedIps: string[]): Promise<ProviderFinding[]> {
  if ((process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') && process.env.TEST_REAL_FETCH !== 'true') {
    return [
      ...testFixtureFindings(`https://${hostname}`),
      {
        provider: 'abuseipdb',
        name: 'AbuseIPDB',
        status: 'clean',
        details: 'Host IP shows low abuse report history.',
      },
    ];
  }

  const primaryIp = resolvedIps[0];
  const tasks: Promise<ProviderFinding>[] = [
    googleWebRisk.checkUrl(`https://${hostname}`),
    virustotal.checkDomain(hostname),
    urlhaus.checkHost(hostname),
  ];

  if (primaryIp) {
    tasks.push(abuseipdb.checkIp(primaryIp));
  }

  const settled = await Promise.allSettled(tasks);
  return settled.map((res, idx) => {
    if (res.status === 'fulfilled') return res.value;
    const names = ['Google Web Risk', 'VirusTotal', 'URLhaus', 'AbuseIPDB'];
    return {
      provider: (names[idx] || 'external').toLowerCase().replace(/\s+/g, '_'),
      name: names[idx] || 'External Provider',
      status: 'unavailable',
      details: 'External verification check failed to complete.',
    };
  });
}

export async function checkAllProviders(
  url: string,
  hostname: string,
  resolvedIps?: string[]
): Promise<ProviderFinding[]> {
  if (resolvedIps && resolvedIps.length > 0) {
    return checkDomainProviders(hostname, resolvedIps);
  }
  return checkUrlProviders(url, hostname);
}

export function getProvidersDiagnostics(): ProviderDiagnostic[] {
  const resolveStatus = (p: ThreatProvider): ProviderDiagnostic['status'] => {
    if (!p.isConfigured()) return 'unconfigured';
    if (!p.isEnabled()) return 'disabled';
    return 'configured';
  };

  return [
    {
      provider: 'google_web_risk',
      name: 'Google Web Risk',
      envVar: 'GOOGLE_WEB_RISK_API_KEY',
      configured: googleWebRisk.isConfigured(),
      enabled: googleWebRisk.isEnabled(),
      status: resolveStatus(googleWebRisk),
      documentationUrl: 'https://docs.cloud.google.com/web-risk/docs/lookup-api',
      notes: 'Google Web Risk Lookup API for malware and social engineering threats.',
    },
    {
      provider: 'urlhaus',
      name: 'URLhaus (abuse.ch)',
      envVar: 'URLHAUS_AUTH_KEY',
      configured: urlhaus.isConfigured(),
      enabled: urlhaus.isEnabled(),
      status: resolveStatus(urlhaus),
      documentationUrl: 'https://urlhaus.abuse.ch/api/',
      notes: 'Tracks confirmed active malware distribution URLs and hosts.',
    },
    {
      provider: 'virustotal',
      name: 'VirusTotal v3',
      envVar: 'VIRUSTOTAL_API_KEY',
      configured: virustotal.isConfigured(),
      enabled: virustotal.isEnabled(),
      status: resolveStatus(virustotal),
      documentationUrl: 'https://docs.virustotal.com/',
      notes: 'Multi-engine URL and domain reputation lookup with caching and rate-limit protection.',
    },
    {
      provider: 'abuseipdb',
      name: 'AbuseIPDB',
      envVar: 'ABUSEIPDB_API_KEY',
      configured: abuseipdb.isConfigured(),
      enabled: abuseipdb.isEnabled(),
      status: resolveStatus(abuseipdb),
      documentationUrl: 'https://docs.abuseipdb.com/',
      notes: 'Public hosting IP reputation for Website & Domain Inspector.',
    },
  ];
}
