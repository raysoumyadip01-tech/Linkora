import { describe, it, expect, beforeAll } from 'vitest';
import express from 'express';
import cookieParser from 'cookie-parser';
import { initDatabase } from '../server/db/client.ts';
import { authenticateSession } from '../server/security/auth.ts';
import { workspaceRouter } from '../server/routes/workspaceRoutes.ts';
import {
  compareHashDigests,
  computeShaHash,
  decodeAndInspectUrl,
  decodeBase64Utf8,
  encodeBase64Utf8,
  evaluatePasswordStrength,
  generateSecurePassword,
} from '../src/utils/cyberTools.ts';

function buildToolsTestApp() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));
  app.use(cookieParser());
  app.use(authenticateSession);
  app.use('/api/workspace', workspaceRouter);
  return app;
}

describe('Cybersecurity Tools Lab — Client-Side Utilities', () => {
  it('Link Decoder unpacks percent-encoding, flags redirect targets, punycode, @ deception, and tracking params', () => {
    const suspicious =
      'https://trusted.example@portal.example/go?next=https%3A%2F%2Fxn--pypal-4ve.example%2Fsignin&utm_source=mail&fbclid=abc123';
    const report = decodeAndInspectUrl(suspicious);

    expect(report.valid).toBe(true);
    expect(report.hostname).toBe('portal.example');
    expect(report.trackingCount).toBe(2);
    expect(report.cleanUrlWithoutTracking).not.toContain('utm_source');
    expect(report.cleanUrlWithoutTracking).not.toContain('fbclid');
    expect(report.warnings.some((w) => w.includes('@'))).toBe(true);
    expect(report.warnings.some((w) => w.includes('embedded redirect destination'))).toBe(true);

    const redirectParam = report.queryParams.find((p) => p.key === 'next');
    expect(redirectParam?.isRedirectTarget).toBe(true);
    expect(redirectParam?.decodedValue).toBe('https://xn--pypal-4ve.example/signin');

    const jsUri = decodeAndInspectUrl('javascript:alert(1)');
    expect(jsUri.valid).toBe(true);
    expect(jsUri.isDangerousScheme).toBe(true);
    expect(jsUri.warnings.length).toBeGreaterThan(0);
  });

  it('Password Strength Checker evaluates weak patterns vs strong passphrases strictly in memory', () => {
    const empty = evaluatePasswordStrength('');
    expect(empty.score).toBe(0);

    const weak = evaluatePasswordStrength('P@ssw0rd');
    expect(weak.tier).toBe('Very Weak');
    expect(weak.warnings.some((w) => w.toLowerCase().includes('common password'))).toBe(true);

    const sequential = evaluatePasswordStrength('abcd1234!');
    expect(sequential.warnings.some((w) => w.toLowerCase().includes('sequential'))).toBe(true);

    const strong = evaluatePasswordStrength('K9#vM!2xR7qL@4nP8wZ$');
    expect(strong.score).toBeGreaterThanOrEqual(80);
    expect(['Strong', 'Very Strong']).toContain(strong.tier);
    expect(strong.entropyBits).toBeGreaterThan(75);
  });

  it('Secure Password Generator enforces Web Crypto CSPRNG, length, character sets, and ambiguous exclusion', () => {
    const pwd = generateSecurePassword({
      length: 28,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
      excludeAmbiguous: true,
    });
    expect(pwd.length).toBe(28);
    expect(/[A-Z]/.test(pwd)).toBe(true);
    expect(/[a-z]/.test(pwd)).toBe(true);
    expect(/\d/.test(pwd)).toBe(true);
    expect(/[^A-Za-z0-9]/.test(pwd)).toBe(true);
    expect(/[0OIl1|]/.test(pwd)).toBe(false);

    const pwd2 = generateSecurePassword({
      length: 28,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
      excludeAmbiguous: true,
    });
    expect(pwd).not.toBe(pwd2);
  });

  it('SHA-256 / SHA-512 Hash Generator matches standard NIST test vectors and compares digests accurately', async () => {
    const sha256Abc = await computeShaHash('abc', 'SHA-256');
    expect(sha256Abc).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');

    const sha512AbcUpper = await computeShaHash('abc', 'SHA-512', true);
    expect(sha512AbcUpper).toBe(
      'DDAF35A193617ABACC417349AE20413112E6FA4E89A97EA20A9EEEE64B55D39A2192992A274FC1A836BA3C23A3FEEBBD454D4423643CE80E2A9AC94FA54CA49F'
    );

    const match = compareHashDigests(sha256Abc, sha256Abc.toUpperCase());
    expect(match.state).toBe('match');

    const mismatch = compareHashDigests(sha256Abc, '0'.repeat(64));
    expect(mismatch.state).toBe('mismatch');

    const badHex = compareHashDigests(sha256Abc, 'not-hex!');
    expect(badHex.state).toBe('invalid_format');
  });

  it('Base64 Encoder and Decoder handles UTF-8, URL-safe mode, and malformed input errors', () => {
    const original = 'Linkora Security Check — café 🔐';
    const encoded = encodeBase64Utf8(original);
    expect(decodeBase64Utf8(encoded)).toBe(original);

    const urlSafe = encodeBase64Utf8('https://example.com/?a=1+2&b=3/4', true);
    expect(urlSafe.includes('+')).toBe(false);
    expect(urlSafe.includes('/')).toBe(false);
    expect(decodeBase64Utf8(urlSafe, true)).toBe('https://example.com/?a=1+2&b=3/4');

    expect(() => decodeBase64Utf8('!!!not-valid-base64!!!')).toThrow();
    expect(() => decodeBase64Utf8('abcde')).toThrow();
  });
});

describe('Cybersecurity Tools Lab — Server Endpoints & SSRF Guards', () => {
  beforeAll(async () => {
    await initDatabase();
  });

  it('inspects HTTP security headers, performs DNS lookup, checks reputation honestly, and blocks SSRF targets', async () => {
    const app = buildToolsTestApp();
    const server = app.listen(0);
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const post = async (path: string, body: unknown) => {
        const resp = await fetch(`${baseUrl}${path}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        return { status: resp.status, data: await resp.json() };
      };

      // 1. HTTP Security Header Analyzer
      const hdrOk = await post('/api/workspace/tools/headers', { url: 'https://example.com' });
      expect(hdrOk.status).toBe(200);
      expect(hdrOk.data.result.headers.length).toBe(7);
      expect(hdrOk.data.result.httpsUsed).toBe(true);
      expect(hdrOk.data.result.passedCount).toBe(7);

      // SSRF protections on Header Analyzer
      for (const blockedUrl of [
        'http://127.0.0.1',
        'http://169.254.169.254/latest/meta-data/',
        'http://localhost:3000',
        'https://example.com:8443',
        'file:///etc/passwd',
      ]) {
        const blocked = await post('/api/workspace/tools/headers', { url: blockedUrl });
        expect(blocked.status).toBe(400);
      }

      // 2. DNS Lookup
      const dnsOk = await post('/api/workspace/tools/dns', { domain: 'https://example.com/path' });
      expect(dnsOk.status).toBe(200);
      expect(dnsOk.data.result.domain).toBe('example.com');
      expect(dnsOk.data.result.records.A).toContain('93.184.216.34');
      expect(dnsOk.data.result.hasSpf).toBe(true);
      expect(dnsOk.data.result.hasDmarc).toBe(true);

      const dnsLocal = await post('/api/workspace/tools/dns', { domain: 'internal.local' });
      expect(dnsLocal.status).toBe(400);

      const dnsIp = await post('/api/workspace/tools/dns', { domain: '93.184.216.34' });
      expect(dnsIp.status).toBe(400);

      // 3. IP & Domain Reputation Checker
      const repDomain = await post('/api/workspace/tools/reputation', { target: 'example.com' });
      expect(repDomain.status).toBe(200);
      expect(repDomain.data.result.targetType).toBe('domain');
      expect(repDomain.data.result.resolvedIps).toContain('93.184.216.34');
      // Never fabricates clean when API keys are unconfigured in test environment
      if (repDomain.data.result.checkedProvidersCount === 0) {
        expect(repDomain.data.result.verdict).toBe('insufficient_data');
      }

      const repIp = await post('/api/workspace/tools/reputation', { target: '93.184.216.34' });
      expect(repIp.status).toBe(200);
      expect(repIp.data.result.targetType).toBe('ip');

      // Private / loopback / metadata IP blocking on Reputation Checker
      for (const blockedTarget of ['127.0.0.1', '10.0.0.5', '192.168.1.1', '169.254.169.254', '::1', 'localhost']) {
        const blocked = await post('/api/workspace/tools/reputation', { target: blockedTarget });
        expect(blocked.status).toBe(400);
      }
    } finally {
      server.close();
    }
  });
});
