import { describe, it, expect } from 'vitest';
import { scanUrl } from '../server/engine/urlScanner.ts';

describe('URL Scanner - Input Validation & Structural Analysis', () => {
  it('correctly handles invalid and unsupported protocol links', async () => {
    const result = await scanUrl('javascript:alert(1)');
    expect(result.verdict).toBe('UNABLE TO VERIFY');
    const syntaxCheck = result.checks.find((c) => c.id === 'syntax_validation');
    expect(syntaxCheck).toBeDefined();
    expect(syntaxCheck?.status).toBe('failed');
  });

  it('detects suspicious @ userinfo symbol deception as MALICIOUS', async () => {
    const result = await scanUrl('https://paypal.com@fake-phishing-login.example/webapps/mpp/home');
    expect(result.verdict).toBe('MALICIOUS');
    const atCheck = result.checks.find((c) => c.id === 'userinfo_trick');
    expect(atCheck).toBeDefined();
    expect(atCheck?.status).toBe('failed');
  });

  it('flags raw IP address hostnames as SUSPICIOUS', async () => {
    const result = await scanUrl('http://192.0.2.1/login');
    const ipCheck = result.checks.find((c) => c.id === 'ip_hostname');
    expect(ipCheck).toBeDefined();
    expect(ipCheck?.status).toBe('warning');
    expect(result.verdict).toBe('SUSPICIOUS');
  });

  it('flags internationalized homoglyph lookalikes (IDN)', async () => {
    const result = await scanUrl('https://xn--e1afmkfd.xn--p1ai');
    const idnCheck = result.checks.find((c) => c.id === 'homoglyph_punycode');
    expect(idnCheck).toBeDefined();
    expect(idnCheck?.status).toBe('warning');
  });

  it('flags URL shortening services', async () => {
    const result = await scanUrl('https://bit.ly/3xY8zW');
    const shortenerCheck = result.checks.find((c) => c.id === 'url_shortener');
    expect(shortenerCheck).toBeDefined();
    expect(shortenerCheck?.status).toBe('warning');
  });

  it('flags non-standard ports (e.g. :8443)', async () => {
    const result = await scanUrl('https://example.com:8443/auth');
    const portCheck = result.checks.find((c) => c.id === 'custom_port');
    expect(portCheck).toBeDefined();
    expect(portCheck?.status).toBe('warning');
  });

  it('completes scan on legitimate domains as LIKELY SAFE', async () => {
    const result = await scanUrl('https://wikipedia.org');
    expect(result.id).toBeDefined();
    expect(result.sanitizedInput).toContain('wikipedia.org');
    expect(result.verdict).toBe('LIKELY SAFE');
    expect(result.explanation.overallAssessment).toBeDefined();
    expect(result.explanation.recommendedAction).toBeDefined();
  });

  it('flags confirmed malware URLs as MALICIOUS', async () => {
    const result = await scanUrl('https://known-malware.com/payload.exe');
    expect(result.verdict).toBe('MALICIOUS');
  });
});
