import dns from 'node:dns/promises';
import net from 'node:net';
import {
  assertPublicHostname,
  checkHttpToHttpsRedirect,
  inspectSafeRedirects,
  isPrivateOrReservedIP,
  normalizeAndValidateUrl,
} from '../security/validation.ts';
import { analyzeHttpHeaders } from './websiteSecurityAnalyzer.ts';
import { queryRdap } from './domainInspector.ts';
import { AbuseIPDBProvider } from '../providers/abuseipdb.ts';
import { VirusTotalProvider } from '../providers/virustotal.ts';
import { URLhausProvider } from '../providers/urlhaus.ts';
import { GoogleWebRiskProvider } from '../providers/googleWebRisk.ts';
import type {
  DnsLookupResult,
  DnsRecordCaa,
  DnsRecordMx,
  HeaderAnalyzerResult,
  ReputationLookupResult,
  ReputationProviderResult,
} from '../types/index.ts';

export class ToolValidationError extends Error {
  statusCode: number;

  constructor(message: string, statusCode = 400) {
    super(message);
    this.name = 'ToolValidationError';
    this.statusCode = statusCode;
  }
}

const RESTRICTED_DOMAIN_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.lan',
  '.corp',
  '.home',
  '.arpa',
];

const SECURITY_HEADER_KEYS = [
  'strict-transport-security',
  'content-security-policy',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
  'cross-origin-opener-policy',
];

function isRestrictedDomainName(hostname: string): boolean {
  const lower = hostname.toLowerCase().trim();
  if (!lower || lower === 'localhost') return true;
  return RESTRICTED_DOMAIN_SUFFIXES.some((suffix) => lower.endsWith(suffix));
}

function extractDomainHostname(rawInput: string): string {
  const trimmed = (rawInput || '').trim().replace(/[\x00-\x1F\x7F]/g, '').replace(/\.+$/, '');
  if (!trimmed) {
    throw new ToolValidationError('Please enter a valid domain name.');
  }

  let candidate = trimmed;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate) || candidate.includes('/')) {
    const withProto = /^https?:\/\//i.test(candidate) ? candidate : `https://${candidate}`;
    try {
      const parsed = new URL(withProto);
      candidate = parsed.hostname;
    } catch {
      throw new ToolValidationError('Could not extract a valid domain name from your input.');
    }
  }

  // Strip optional port if someone entered example.com:443
  if (candidate.includes(':') && !net.isIPv6(candidate.replace(/^\[|\]$/g, ''))) {
    candidate = candidate.split(':')[0];
  }

  const normalized = candidate.toLowerCase().trim().replace(/\.+$/, '');
  if (!normalized || normalized.length > 253) {
    throw new ToolValidationError('Domain name must be between 1 and 253 characters.');
  }

  if (net.isIP(normalized.replace(/^\[|\]$/g, ''))) {
    throw new ToolValidationError('Please enter a domain name (such as example.com) rather than an IP address.');
  }

  if (isRestrictedDomainName(normalized)) {
    throw new ToolValidationError('Local, loopback, and internal network domain names are blocked.');
  }

  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(normalized)) {
    throw new ToolValidationError('Please enter a valid public domain name (for example: example.com).');
  }

  return normalized;
}

// ============================================================================
// Tool 2: HTTP Security Header Analyzer (Server-Side with Strict SSRF Protection)
// ============================================================================

export async function analyzeSecurityHeadersUrl(rawUrl: string): Promise<HeaderAnalyzerResult> {
  const norm = normalizeAndValidateUrl(rawUrl);
  if (!norm.valid) {
    throw new ToolValidationError(norm.error || 'Please enter a valid HTTP or HTTPS URL.');
  }

  if (norm.port && norm.port !== '80' && norm.port !== '443') {
    throw new ToolValidationError('Only standard web ports (80 and 443) are permitted for header inspection.');
  }

  // Assert public host before opening any connection (blocks private/loopback/link-local/reserved IPs)
  try {
    await assertPublicHostname(norm.hostname);
  } catch (err: unknown) {
    throw new ToolValidationError(
      err instanceof Error ? err.message : 'Target hostname resolves to a restricted network address.'
    );
  }

  const redirectInfo = await inspectSafeRedirects(norm.normalizedUrl, 4);
  if (redirectInfo.blockedReason) {
    throw new ToolValidationError(redirectInfo.blockedReason);
  }

  const finalHost = redirectInfo.finalHostname || norm.hostname;
  const httpRedirectsToHttps = await checkHttpToHttpsRedirect(finalHost);

  const finalIsHttps = redirectInfo.finalUrl.startsWith('https://');
  const headers = analyzeHttpHeaders(redirectInfo.finalHeaders, { isHttps: finalIsHttps });
  const passedCount = headers.filter((h) => h.status === 'detected').length;
  const warningCount = headers.filter((h) => h.status === 'missing' || h.status === 'misconfigured').length;

  const observedHeaderKeys = redirectInfo.finalHeaders
    ? SECURITY_HEADER_KEYS.filter((k) => redirectInfo.finalHeaders?.[k] !== undefined)
    : [];

  let summary = '';
  if (!redirectInfo.finalHeaders) {
    summary =
      redirectInfo.httpConnectionError ||
      'Could not retrieve HTTP response headers from the destination server.';
  } else if (passedCount === headers.length) {
    summary = `All ${headers.length} inspected HTTP security headers are configured properly over ${finalIsHttps ? 'HTTPS' : 'HTTP'}.`;
  } else if (passedCount >= 4) {
    summary = `${passedCount} of ${headers.length} security headers passed inspection; ${warningCount} ${warningCount === 1 ? 'header needs' : 'headers need'} attention.`;
  } else {
    summary = `Only ${passedCount} of ${headers.length} security headers passed inspection; ${warningCount} are missing or misconfigured.`;
  }

  return {
    requestedUrl: norm.sanitizedUrl,
    finalUrl: redirectInfo.finalUrl,
    finalHostname: finalHost,
    statusCode: redirectInfo.finalStatusCode ?? null,
    httpsUsed: finalIsHttps,
    tlsVerifiedOnFetch: Boolean(redirectInfo.tlsVerifiedOnFetch),
    httpRedirectsToHttps,
    redirectCount: redirectInfo.redirectCount,
    hops: redirectInfo.hops,
    crossDomainRedirect: redirectInfo.crossDomainRedirect,
    httpDowngrade: redirectInfo.httpDowngrade,
    passedCount,
    warningCount,
    headers,
    rawSecurityHeaderNames: observedHeaderKeys,
    summary,
  };
}

// ============================================================================
// Tool 7: DNS Lookup (Safe Server-Side DNS Resolution)
// ============================================================================

export async function performDnsLookup(rawInput: string): Promise<DnsLookupResult> {
  const domain = extractDomainHostname(rawInput);
  const queriedAt = new Date().toISOString();

  if ((process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') && process.env.TEST_REAL_FETCH !== 'true') {
    const sampleSpf = 'v=spf1 include:_spf.example.com -all';
    const sampleDmarc = 'v=DMARC1; p=reject; rua=mailto:dmarc@' + domain;
    const txt = [sampleSpf, 'linkora-verification=test'];
    return {
      domain,
      queriedAt,
      records: {
        A: ['93.184.216.34'],
        AAAA: ['2606:2800:220:1:248:1893:25c8:1946'],
        MX: [{ exchange: `mail.${domain}`, priority: 10 }],
        TXT: txt,
        NS: [`ns1.${domain}`, `ns2.${domain}`],
        CNAME: [],
        CAA: [{ critical: 0, issue: 'letsencrypt.org' }],
      },
      hasSpf: true,
      hasDmarc: true,
      spfRecord: sampleSpf,
      dmarcRecord: sampleDmarc,
      privateIpWarning: false,
      totalRecordsCount: 8,
      notes: [
        'SPF and DMARC email authentication records are present.',
        'All resolved IP addresses are routable public addresses.',
      ],
    };
  }

  const [aRes, aaaaRes, mxRes, txtRes, nsRes, cnameRes, caaRes, dmarcRes] = await Promise.allSettled([
    dns.resolve4(domain),
    dns.resolve6(domain),
    dns.resolveMx(domain),
    dns.resolveTxt(domain),
    dns.resolveNs(domain),
    dns.resolveCname(domain),
    dns.resolveCaa(domain),
    dns.resolveTxt(`_dmarc.${domain}`),
  ]);

  const aRecords = aRes.status === 'fulfilled' ? aRes.value : [];
  const aaaaRecords = aaaaRes.status === 'fulfilled' ? aaaaRes.value : [];
  const mxRecords: DnsRecordMx[] =
    mxRes.status === 'fulfilled'
      ? [...mxRes.value].sort((x, y) => x.priority - y.priority)
      : [];
  const txtRecords =
    txtRes.status === 'fulfilled'
      ? txtRes.value.map((chunks) => chunks.join('')).filter(Boolean)
      : [];
  const nsRecords = nsRes.status === 'fulfilled' ? nsRes.value : [];
  const cnameRecords = cnameRes.status === 'fulfilled' ? cnameRes.value : [];
  const caaRecords: DnsRecordCaa[] =
    caaRes.status === 'fulfilled'
      ? caaRes.value.map((entry) => ({
          critical: entry.critical ?? 0,
          issue: entry.issue,
          issuewild: entry.issuewild,
          iodef: entry.iodef,
        }))
      : [];
  const dmarcTxtRecords =
    dmarcRes.status === 'fulfilled'
      ? dmarcRes.value.map((chunks) => chunks.join('')).filter(Boolean)
      : [];

  const spfRecord = txtRecords.find((r) => /^v=spf1\b/i.test(r.trim()));
  const dmarcRecord = dmarcTxtRecords.find((r) => /^v=dmarc1\b/i.test(r.trim()));
  const hasSpf = Boolean(spfRecord);
  const hasDmarc = Boolean(dmarcRecord);

  const privateIpWarning = [...aRecords, ...aaaaRecords].some((ip) => isPrivateOrReservedIP(ip));

  const totalRecordsCount =
    aRecords.length +
    aaaaRecords.length +
    mxRecords.length +
    txtRecords.length +
    nsRecords.length +
    cnameRecords.length +
    caaRecords.length +
    (dmarcRecord ? 1 : 0);

  if (totalRecordsCount === 0) {
    throw new ToolValidationError(
      `No active public DNS records were returned for "${domain}". Check spelling or verify whether the domain is registered.`,
      404
    );
  }

  const notes: string[] = [];
  if (privateIpWarning) {
    notes.push('Warning: One or more A/AAAA records resolve to a private, loopback, or reserved IP range.');
  }
  if (!hasSpf) {
    notes.push('No SPF (v=spf1) TXT record found on the root domain.');
  }
  if (!hasDmarc) {
    notes.push(`No DMARC (v=DMARC1) policy record found at _dmarc.${domain}.`);
  }
  if (hasSpf && hasDmarc) {
    notes.push('Both SPF and DMARC email authentication records were detected.');
  }
  if (caaRecords.length > 0) {
    notes.push(`CAA policy restricts TLS certificate issuance (${caaRecords.length} record${caaRecords.length === 1 ? '' : 's'}).`);
  }

  return {
    domain,
    queriedAt,
    records: {
      A: aRecords,
      AAAA: aaaaRecords,
      MX: mxRecords,
      TXT: txtRecords,
      NS: nsRecords,
      CNAME: cnameRecords,
      CAA: caaRecords,
    },
    hasSpf,
    hasDmarc,
    spfRecord,
    dmarcRecord,
    privateIpWarning,
    totalRecordsCount,
    notes,
  };
}

// ============================================================================
// Tool 8: IP and Domain Reputation Checker (Real Threat Intel + SSRF Guard)
// ============================================================================

export async function checkIpOrDomainReputation(rawTarget: string): Promise<ReputationLookupResult> {
  const trimmed = (rawTarget || '').trim().replace(/[\x00-\x1F\x7F]/g, '');
  if (!trimmed) {
    throw new ToolValidationError('Please enter a public IP address or domain name.');
  }

  const strippedBrackets = trimmed.replace(/^\[|\]$/g, '');
  const isLiteralIp = net.isIP(strippedBrackets) !== 0;

  const abuseIpDb = new AbuseIPDBProvider();
  const virusTotal = new VirusTotalProvider();
  const urlhaus = new URLhausProvider();
  const webRisk = new GoogleWebRiskProvider();

  let targetType: 'ip' | 'domain';
  let normalizedTarget: string;
  let resolvedIps: string[] = [];
  let registrationDate: string | undefined;
  let domainAgeDays: number | undefined;
  const providerResults: ReputationProviderResult[] = [];

  if (isLiteralIp) {
    if (isPrivateOrReservedIP(strippedBrackets)) {
      throw new ToolValidationError(
        'Private, loopback, link-local, and reserved IP addresses cannot be checked against external threat intelligence feeds.'
      );
    }

    targetType = 'ip';
    normalizedTarget = strippedBrackets;
    resolvedIps = [strippedBrackets];

    const findings = await Promise.all([
      abuseIpDb.checkIp(normalizedTarget),
      virusTotal.checkIp(normalizedTarget),
      urlhaus.checkHost(normalizedTarget),
    ]);
    for (const f of findings) {
      providerResults.push({
        provider: f.provider,
        name: f.name,
        status: f.status,
        threatType: f.threatType,
        details: f.details || 'Checked.',
        latencyMs: f.latencyMs,
      });
    }
  } else {
    const domain = extractDomainHostname(trimmed);
    targetType = 'domain';
    normalizedTarget = domain;

    try {
      resolvedIps = await assertPublicHostname(domain);
    } catch (err: unknown) {
      throw new ToolValidationError(
        err instanceof Error ? err.message : 'Domain could not be resolved to a public IP address.'
      );
    }

    const [vtFinding, uhFinding, wrFinding, abuseFinding, rdap] = await Promise.all([
      virusTotal.checkDomain(domain),
      urlhaus.checkHost(domain),
      webRisk.checkUrl(`https://${domain}`),
      resolvedIps.length > 0 ? abuseIpDb.checkIp(resolvedIps[0]) : Promise.resolve(null),
      queryRdap(domain),
    ]);

    registrationDate = rdap.registrationDate;
    domainAgeDays = rdap.ageDays;

    const allFindings = [vtFinding, uhFinding, wrFinding, ...(abuseFinding ? [abuseFinding] : [])];
    for (const f of allFindings) {
      providerResults.push({
        provider: f.provider,
        name: f.name,
        status: f.status,
        threatType: f.threatType,
        details: f.details || 'Checked.',
        latencyMs: f.latencyMs,
      });
    }
  }

  const actionable = providerResults.filter(
    (p) => p.status === 'clean' || p.status === 'suspicious' || p.status === 'malicious'
  );
  const maliciousCount = actionable.filter((p) => p.status === 'malicious').length;
  const suspiciousCount = actionable.filter((p) => p.status === 'suspicious').length;
  const unconfiguredOrDown = providerResults.filter(
    (p) => p.status === 'unconfigured' || p.status === 'unavailable' || p.status === 'error'
  );

  let verdict: ReputationLookupResult['verdict'];
  let verdictLabel: string;
  let summary: string;

  if (maliciousCount > 0) {
    verdict = 'flagged';
    verdictLabel = 'Malicious / High Risk Flagged';
    summary = `${maliciousCount} threat intelligence source${maliciousCount === 1 ? '' : 's'} flagged ${normalizedTarget} for malicious or abusive activity.`;
  } else if (suspiciousCount > 0) {
    verdict = 'suspicious';
    verdictLabel = 'Suspicious Activity Reported';
    summary = `${suspiciousCount} threat intelligence source${suspiciousCount === 1 ? '' : 's'} reported elevated risk or abuse signals for ${normalizedTarget}.`;
  } else if (actionable.length > 0) {
    verdict = 'clean';
    verdictLabel = 'No Threats Reported';
    summary = `${actionable.length} active threat intelligence feed${actionable.length === 1 ? '' : 's'} checked ${normalizedTarget} and found no malicious listings.`;
  } else {
    verdict = 'insufficient_data';
    verdictLabel = 'Unable to Verify Reputation';
    summary =
      'No threat intelligence providers returned an active lookup result. Linkora will not assume this target is safe without provider verification.';
  }

  const limitations: string[] = [];
  if (unconfiguredOrDown.length > 0) {
    const names = unconfiguredOrDown.map((p) => p.name).join(', ');
    limitations.push(`Providers not queried or temporarily unavailable: ${names}.`);
  }
  if (targetType === 'domain' && domainAgeDays !== undefined && domainAgeDays < 30) {
    limitations.push(
      `Domain was registered recently (${domainAgeDays} day${domainAgeDays === 1 ? '' : 's'} ago); newly registered domains carry higher phishing risk.`
    );
  }
  if (actionable.length > 0 && unconfiguredOrDown.length === 0) {
    limitations.push('Reputation lookups reflect current feed data and cannot guarantee future safety.');
  }

  return {
    target: trimmed,
    targetType,
    normalizedTarget,
    resolvedIps,
    registrationDate,
    domainAgeDays,
    verdict,
    verdictLabel,
    summary,
    checkedProvidersCount: actionable.length,
    providers: providerResults,
    limitations,
  };
}
