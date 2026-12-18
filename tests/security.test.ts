import { describe, it, expect } from 'vitest';
import {
  isPrivateOrReservedIP,
  normalizeAndValidateUrl,
  inspectSafeRedirects,
} from '../server/security/validation.ts';
import { hashPassword, verifyPassword, hashToken } from '../server/security/auth.ts';

describe('Security - SSRF & Private IP Protection', () => {
  it('correctly blocks loopback addresses (127.0.0.1, ::1, and ::ffff:127.0.0.1)', () => {
    expect(isPrivateOrReservedIP('127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIP('127.0.1.1')).toBe(true);
    expect(isPrivateOrReservedIP('::1')).toBe(true);
    expect(isPrivateOrReservedIP('::ffff:127.0.0.1')).toBe(true);
  });

  it('correctly blocks RFC 1918 private networks (10.x, 172.16-31.x, 192.168.x)', () => {
    expect(isPrivateOrReservedIP('10.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIP('10.254.254.254')).toBe(true);
    expect(isPrivateOrReservedIP('172.16.0.1')).toBe(true);
    expect(isPrivateOrReservedIP('172.31.255.255')).toBe(true);
    expect(isPrivateOrReservedIP('192.168.1.1')).toBe(true);
  });

  it('correctly blocks cloud metadata and link-local addresses (169.254.169.254)', () => {
    expect(isPrivateOrReservedIP('169.254.169.254')).toBe(true);
    expect(isPrivateOrReservedIP('169.254.1.1')).toBe(true);
    expect(isPrivateOrReservedIP('fe80::1')).toBe(true);
  });

  it('allows genuine public IPv4 addresses', () => {
    expect(isPrivateOrReservedIP('8.8.8.8')).toBe(false);
    expect(isPrivateOrReservedIP('1.1.1.1')).toBe(false);
    expect(isPrivateOrReservedIP('142.250.190.46')).toBe(false);
  });

  it('blocks private IP and local hostnames in redirect inspector even when TEST_REAL_FETCH=true', async () => {
    const prev = process.env.TEST_REAL_FETCH;
    process.env.TEST_REAL_FETCH = 'true';
    try {
      const loopbackRes = await inspectSafeRedirects('http://127.0.0.1/admin');
      expect(loopbackRes.blockedReason).toMatch(/private|restricted/i);

      const metaRes = await inspectSafeRedirects('http://169.254.169.254/latest/meta-data/');
      expect(metaRes.blockedReason).toMatch(/private|restricted/i);

      const localRes = await inspectSafeRedirects('https://service.internal/config');
      expect(localRes.blockedReason).toMatch(/internal|local/i);

      const portRes = await inspectSafeRedirects('https://example.com:8443/panel');
      expect(portRes.blockedReason).toMatch(/port/i);
    } finally {
      process.env.TEST_REAL_FETCH = prev;
    }
  });
});

describe('Security - Authentication Cryptography', () => {
  it('securely hashes passwords with random salt and verifies correctly', async () => {
    const rawPass = 'SuperSecretP@ssw0rd2026!';
    const hash = await hashPassword(rawPass);

    expect(hash).toContain(':');
    const [salt, key] = hash.split(':');
    expect(salt.length).toBeGreaterThan(16);
    expect(key.length).toBeGreaterThan(32);

    const match = await verifyPassword(rawPass, hash);
    expect(match).toBe(true);

    const badMatch = await verifyPassword('WrongPassword123', hash);
    expect(badMatch).toBe(false);
  });

  it('hashes session tokens with SHA-256 for database storage', () => {
    const token = 'abcdef1234567890abcdef1234567890';
    const hashed = hashToken(token);
    expect(hashed).toHaveLength(64);
    expect(hashed).toBe(hashToken(token));
  });
});

describe('Security - URL Validation and Privacy Sanitization', () => {
  it('rejects unsupported and dangerous protocols', () => {
    const jsUrl = normalizeAndValidateUrl('javascript:alert(1)');
    expect(jsUrl.valid).toBe(false);

    const fileUrl = normalizeAndValidateUrl('file:///etc/passwd');
    expect(fileUrl.valid).toBe(false);

    const dataUrl = normalizeAndValidateUrl('data:text/html,test');
    expect(dataUrl.valid).toBe(false);
  });

  it('sanitizes sensitive tokens and passwords from query strings', () => {
    const raw = 'https://example.com/reset?token=secret123&session=sess456&email=user@test.com';
    const norm = normalizeAndValidateUrl(raw);
    expect(norm.valid).toBe(true);
    expect(norm.sanitizedUrl).toContain('token=%5BREDACTED%5D');
    expect(norm.sanitizedUrl).toContain('session=%5BREDACTED%5D');
    expect(norm.sanitizedUrl).not.toContain('secret123');
  });

  it('identifies suspicious @ userinfo deception tricks', () => {
    const deception = normalizeAndValidateUrl('https://paypal.com@evil-site.com/login');
    expect(deception.valid).toBe(true);
    expect(deception.hasSuspiciousAt).toBe(true);
    expect(deception.hostname).toBe('evil-site.com');
  });
});
