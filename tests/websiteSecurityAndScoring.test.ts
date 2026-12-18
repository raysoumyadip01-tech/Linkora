import { describe, it, expect } from 'vitest';
import {
  analyzeHttpHeaders,
  analyzeSetCookieHeaders,
  buildWebsiteSecurityAnalysis,
  detectMixedContent,
} from '../server/engine/websiteSecurityAnalyzer.ts';
import { evaluateRisk, mapScoreToCategory } from '../server/engine/riskEngine.ts';
import { scanEmail } from '../server/engine/emailScanner.ts';
import { inspectDomain } from '../server/engine/domainInspector.ts';
import { scanUrl } from '../server/engine/urlScanner.ts';
import type { ProviderFinding, SecurityCheckItem } from '../server/types/index.ts';

describe('HTTP Security Headers Analysis', () => {
  it('marks all 7 headers not_checked when response headers are unavailable', () => {
    const headers = analyzeHttpHeaders(undefined, { isHttps: true });
    expect(headers).toHaveLength(7);
    expect(headers.every((h) => h.status === 'not_checked')).toBe(true);
  });

  it('detects missing headers and clearly identifies misconfigured / weak directives', () => {
    const headers = analyzeHttpHeaders(
      {
        'strict-transport-security': 'max-age=0',
        'content-security-policy': "default-src *; script-src 'unsafe-inline' 'unsafe-eval'",
        'x-frame-options': 'ALLOW-FROM https://evil.example',
        'x-content-type-options': 'sniff',
        'referrer-policy': 'unsafe-url',
        'permissions-policy': 'camera=*',
        'cross-origin-opener-policy': 'unsafe-none',
      },
      { isHttps: true }
    );

    expect(headers.every((h) => h.status === 'misconfigured')).toBe(true);
    expect(headers.every((h) => Boolean(h.purpose && h.whyItMatters && h.recommendation))).toBe(true);
  });

  it('marks properly hardened headers as detected and passes X-Frame-Options when CSP frame-ancestors is present', () => {
    const headers = analyzeHttpHeaders(
      {
        'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
        'content-security-policy': "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'permissions-policy': 'camera=(), microphone=(), geolocation=()',
        'cross-origin-opener-policy': 'same-origin',
      },
      { isHttps: true }
    );

    expect(headers.every((h) => h.status === 'detected')).toBe(true);
  });
});

describe('Observable Cookie Security Analysis', () => {
  it('flags missing Secure, HttpOnly, SameSite, and invalid SameSite=None without Secure', () => {
    const cookies = analyzeSetCookieHeaders(
      [
        'sid=abc123; Path=/; Domain=.example.com',
        'pref=dark; Secure; HttpOnly; SameSite=Lax; Path=/',
        'cross=xyz; HttpOnly; SameSite=None',
      ],
      { inspected: true, isHttps: true }
    );

    expect(cookies.inspected).toBe(true);
    expect(cookies.cookieCount).toBe(3);
    expect(cookies.scopeNote).toContain('Set-Cookie');

    const sid = cookies.cookies[0];
    expect(sid.name).toBe('sid');
    expect(sid.domain).toBe('.example.com');
    expect(sid.path).toBe('/');
    expect(sid.missingAttributes).toEqual(['Secure', 'HttpOnly', 'SameSite']);

    const pref = cookies.cookies[1];
    expect(pref.status).toBe('passed');
    expect(pref.issues).toHaveLength(0);

    const cross = cookies.cookies[2];
    expect(cross.sameSite).toBe('None');
    expect(cross.secure).toBe(false);
    expect(cross.issues.some((i) => i.includes('SameSite=None'))).toBe(true);
  });
});

describe('Mixed HTTP/HTTPS Content Detection', () => {
  it('detects active and passive mixed http:// references inside HTTPS HTML markup', () => {
    const html = `
      <html>
        <head><script src="http://cdn.example.com/app.js"></script></head>
        <body><img src="http://assets.example.com/logo.png" /></body>
      </html>
    `;
    const res = detectMixedContent(html, true);
    expect(res.checked).toBe(true);
    expect(res.activeCount).toBe(1);
    expect(res.passiveCount).toBe(1);
    expect(res.status).toBe('warning');
  });
});

describe('Weighted Risk Scoring Engine', () => {
  it('maps score ranges accurately to Low, Moderate, High, and Critical categories', () => {
    expect(mapScoreToCategory(0)).toBe('Low Risk');
    expect(mapScoreToCategory(20)).toBe('Low Risk');
    expect(mapScoreToCategory(21)).toBe('Moderate Risk');
    expect(mapScoreToCategory(40)).toBe('Moderate Risk');
    expect(mapScoreToCategory(41)).toBe('High Risk');
    expect(mapScoreToCategory(70)).toBe('High Risk');
    expect(mapScoreToCategory(71)).toBe('Critical Risk');
    expect(mapScoreToCategory(100)).toBe('Critical Risk');
  });

  it('bounds missing header penalties to <= 20 and never marks clean HTTPS site MALICIOUS for missing headers', () => {
    const cleanProviders: ProviderFinding[] = [
      { provider: 'google_web_risk', name: 'Google Web Risk', status: 'clean' },
      { provider: 'virustotal', name: 'VirusTotal', status: 'clean' },
    ];

    const built = buildWebsiteSecurityAnalysis({
      targetHost: 'example.com',
      inspectedUrl: 'https://example.com',
      isHttps: true,
      certInfo: { valid: true, issuer: 'DigiCert', daysRemaining: 180 },
      httpRedirectsToHttps: 'yes',
      redirectSummary: {
        checked: true,
        redirectCount: 0,
        hops: ['https://example.com'],
        finalUrl: 'https://example.com',
        finalHostname: 'example.com',
        crossDomainRedirect: false,
        httpDowngrade: false,
        finalStatusCode: 200,
        finalHeaders: {}, // All 7 headers missing
        setCookieHeaders: [],
        tlsVerifiedOnFetch: true,
      },
      dnsSignals: {
        resolvedIpCount: 1,
        primaryIp: '93.184.216.34',
        mxRecordsCount: 1,
        nsCount: 2,
        hasSpfRecord: true,
        hasDmarcRecord: true,
        redirectCount: 0,
        crossDomainRedirect: false,
        httpDowngrade: false,
      },
      providers: cleanProviders,
    });

    const evalRes = evaluateRisk({
      providers: cleanProviders,
      checks: built.additionalChecks,
      targetType: 'domain',
      targetIdentifier: 'example.com',
      requireExternalVerification: true,
      websiteSecurity: built.analysis,
    });

    expect(evalRes.verdict).toBe('LIKELY SAFE');
    expect(evalRes.riskScore).toBeLessThanOrEqual(20);
    expect(evalRes.riskCategory).toBe('Low Risk');
    expect(evalRes.scoreBreakdown.warningCount).toBe(7); // 7 missing headers tracked accurately
  });

  it('weights confirmed malicious threat-intel far higher than headers and deduplicates provider+wrapper', () => {
    const providers: ProviderFinding[] = [
      { provider: 'urlhaus', name: 'URLhaus', status: 'malicious', threatType: 'malware_download' },
      { provider: 'google_web_risk', name: 'Google Web Risk', status: 'clean' },
    ];
    const checks: SecurityCheckItem[] = [
      {
        id: 'threat_intel_match',
        title: 'Confirmed Threat Database Match',
        status: 'failed',
        evidenceType: 'threat_intel',
        summary: 'Wrapper check mirroring provider finding.',
      },
    ];

    const evalRes = evaluateRisk({
      providers,
      checks,
      targetType: 'url',
      targetIdentifier: 'bad-site.example',
      requireExternalVerification: true,
    });

    expect(evalRes.verdict).toBe('MALICIOUS');
    expect(evalRes.riskScore).toBeGreaterThanOrEqual(71);
    expect(evalRes.riskCategory).toBe('Critical Risk');
    // Wrapper should not be double-counted as a second independent penalty
    expect(evalRes.scoreBreakdown.evidence).toHaveLength(1);
    expect(evalRes.scoreBreakdown.evidence[0].id).toBe('threat_intel_malicious');
  });

  it('returns null riskScore and Unable to Verify when all external checks are unavailable', () => {
    const providers: ProviderFinding[] = [
      { provider: 'google_web_risk', name: 'Google Web Risk', status: 'unavailable' },
      { provider: 'virustotal', name: 'VirusTotal', status: 'unconfigured' },
    ];
    const evalRes = evaluateRisk({
      providers,
      checks: [{ id: 'dns_resolution', title: 'Public Host', status: 'passed', evidenceType: 'verification', summary: 'OK' }],
      targetType: 'domain',
      targetIdentifier: 'unknown.example',
      requireExternalVerification: true,
    });

    expect(evalRes.verdict).toBe('UNABLE TO VERIFY');
    expect(evalRes.riskScore).toBeNull();
    expect(evalRes.riskCategory).toBe('Unable to Verify');
    expect(evalRes.scoreBreakdown.notCheckedCount).toBe(2);
    expect(evalRes.scoreBreakdown.coverageNote).toBeTruthy();
  });

  it('handles TLS failure and unencrypted HTTP with proportionate transport penalties', () => {
    const providers: ProviderFinding[] = [
      { provider: 'virustotal', name: 'VirusTotal', status: 'clean' },
    ];
    const built = buildWebsiteSecurityAnalysis({
      targetHost: 'plain-http.example',
      inspectedUrl: 'http://plain-http.example',
      isHttps: false,
      httpRedirectsToHttps: 'no',
      redirectSummary: {
        checked: true,
        redirectCount: 0,
        hops: ['http://plain-http.example'],
        finalUrl: 'http://plain-http.example',
        finalHostname: 'plain-http.example',
        crossDomainRedirect: false,
        httpDowngrade: false,
        finalStatusCode: 200,
        finalHeaders: { 'x-content-type-options': 'nosniff' },
        setCookieHeaders: ['session=1; Path=/'],
        tlsVerifiedOnFetch: false,
      },
      dnsSignals: {
        resolvedIpCount: 1,
        mxRecordsCount: 0,
        nsCount: 2,
        hasSpfRecord: false,
        hasDmarcRecord: false,
        redirectCount: 0,
        crossDomainRedirect: false,
        httpDowngrade: false,
      },
      providers,
    });

    const evalRes = evaluateRisk({
      providers,
      checks: built.additionalChecks,
      targetType: 'domain',
      targetIdentifier: 'plain-http.example',
      requireExternalVerification: true,
      websiteSecurity: built.analysis,
    });

    expect(evalRes.verdict).toBe('SUSPICIOUS');
    expect(evalRes.riskScore).toBeGreaterThanOrEqual(21);
    expect(evalRes.riskScore).toBeLessThanOrEqual(50);
  });
});

describe('Scanner Integration Consistency', () => {
  it('returns riskScore and websiteSecurity on domain and URL scans', async () => {
    const domRes = await inspectDomain('wikipedia.org');
    expect(typeof domRes.riskScore).toBe('number');
    expect(domRes.riskCategory).toBe('Low Risk');
    expect(domRes.websiteSecurity).toBeDefined();
    expect(domRes.websiteSecurity?.headers).toHaveLength(7);

    const urlRes = await scanUrl('https://wikipedia.org/wiki/Security');
    expect(typeof urlRes.riskScore).toBe('number');
    expect(urlRes.websiteSecurity).toBeDefined();
    expect(urlRes.scoreBreakdown).toBeDefined();
  });

  it('keeps Email Phishing Checker free of website HTTP header inspection results', async () => {
    const emailRes = await scanEmail(
      'From: "PayPal Billing" <alerts@fake-billing-verify.example>\nSubject: Immediate action required\n\nVerify your account suspended within 24 hours: https://fake-billing-verify.example/login',
      true
    );

    expect(emailRes.scanType).toBe('email');
    expect(emailRes.websiteSecurity).toBeUndefined();
    expect(typeof emailRes.riskScore).toBe('number');
    expect(emailRes.riskCategory).toBeDefined();
    expect(emailRes.scoreBreakdown).toBeDefined();
  });
});
