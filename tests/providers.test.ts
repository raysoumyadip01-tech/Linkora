import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { GoogleWebRiskProvider } from '../server/providers/googleWebRisk.ts';
import { URLhausProvider } from '../server/providers/urlhaus.ts';
import { VirusTotalProvider, resetVirusTotalCooldownForTests } from '../server/providers/virustotal.ts';
import { AbuseIPDBProvider } from '../server/providers/abuseipdb.ts';
import { getProvidersDiagnostics } from '../server/providers/index.ts';

describe('Threat Providers - Credentials, Timeouts, Rate Limits & Error Handling', () => {
  const originalEnv = { ...process.env };
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    delete process.env.GOOGLE_WEB_RISK_API_KEY;
    delete process.env.URLHAUS_AUTH_KEY;
    delete process.env.VIRUSTOTAL_API_KEY;
    delete process.env.ABUSEIPDB_API_KEY;
    delete process.env.ENABLE_WEB_RISK;
    delete process.env.ENABLE_URLHAUS;
    delete process.env.ENABLE_VIRUSTOTAL;
    delete process.env.ENABLE_ABUSEIPDB;
    resetVirusTotalCooldownForTests();
  });

  afterEach(() => {
    process.env = { ...originalEnv };
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it('marks every provider as unconfigured (never clean) when credentials are missing', async () => {
    const webRisk = new GoogleWebRiskProvider();
    const urlhaus = new URLhausProvider();
    const vt = new VirusTotalProvider();
    const abuse = new AbuseIPDBProvider();

    const r1 = await webRisk.checkUrl('https://example.com');
    const r2 = await urlhaus.checkUrl('https://example.com');
    const r3 = await vt.checkUrl('https://example.com', 'example.com');
    const r4 = await abuse.checkIp('93.184.216.34');

    expect(r1.status).toBe('unconfigured');
    expect(r2.status).toBe('unconfigured');
    expect(r3.status).toBe('unconfigured');
    expect(r4.status).toBe('unconfigured');
  });

  it('lists all 4 configured provider slots in diagnostics', () => {
    const diags = getProvidersDiagnostics();
    expect(diags.length).toBe(4);
    expect(diags.map((d) => d.envVar)).toEqual([
      'GOOGLE_WEB_RISK_API_KEY',
      'URLHAUS_AUTH_KEY',
      'VIRUSTOTAL_API_KEY',
      'ABUSEIPDB_API_KEY',
    ]);
  });

  it('auto-enables Google Web Risk, URLhaus, VirusTotal, and AbuseIPDB when valid keys are present', () => {
    process.env.GOOGLE_WEB_RISK_API_KEY = 'test-webrisk-key';
    process.env.URLHAUS_AUTH_KEY = 'test-urlhaus-key';
    process.env.VIRUSTOTAL_API_KEY = 'test-vt-key';
    process.env.ABUSEIPDB_API_KEY = 'test-abuse-key';

    expect(new GoogleWebRiskProvider().isEnabled()).toBe(true);
    expect(new URLhausProvider().isEnabled()).toBe(true);
    expect(new VirusTotalProvider().isEnabled()).toBe(true);
    expect(new AbuseIPDBProvider().isEnabled()).toBe(true);
  });

  it('handles HTTP 403 / unavailable responses gracefully without marking clean', async () => {
    process.env.GOOGLE_WEB_RISK_API_KEY = 'test-webrisk-key';
    globalThis.fetch = vi.fn().mockResolvedValue(new Response('{}', { status: 403 }));

    const webRisk = new GoogleWebRiskProvider();
    const res = await webRisk.checkUrl('https://example-403.test');
    expect(res.status).toBe('unavailable');
  });

  it('handles VirusTotal HTTP 429 rate limits gracefully with cooldown', async () => {
    process.env.VIRUSTOTAL_API_KEY = 'test-vt-key';
    globalThis.fetch = vi.fn().mockResolvedValue(new Response('{}', { status: 429 }));

    const vt = new VirusTotalProvider();
    const res = await vt.checkDomain('rate-limited.example');
    expect(res.status).toBe('unavailable');

    // Subsequent call during cooldown should short-circuit without calling fetch again
    const res2 = await vt.checkDomain('another-domain.example');
    expect(res2.status).toBe('unavailable');
    expect(globalThis.fetch).toHaveBeenCalledTimes(1);
  });

  it('handles provider request timeouts (AbortError) as unavailable, never clean', async () => {
    process.env.URLHAUS_AUTH_KEY = 'test-urlhaus-key';
    const abortErr = new Error('The operation was aborted');
    abortErr.name = 'AbortError';
    globalThis.fetch = vi.fn().mockRejectedValue(abortErr);

    const urlhaus = new URLhausProvider();
    const res = await urlhaus.checkUrl('https://timeout-test.example');
    expect(res.status).toBe('unavailable');
  });

  it('refuses to query AbuseIPDB for private or loopback IP addresses', async () => {
    process.env.ABUSEIPDB_API_KEY = 'test-abuse-key';
    const fetchSpy = vi.fn();
    globalThis.fetch = fetchSpy;

    const abuse = new AbuseIPDBProvider();
    const res = await abuse.checkIp('192.168.1.50');
    expect(res.status).toBe('unavailable');
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
