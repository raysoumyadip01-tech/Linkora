import { describe, it, expect } from 'vitest';
import { inspectDomain } from '../server/engine/domainInspector.ts';

describe('Website & Domain Inspector - Validation, Heuristics & SSRF', () => {
  it('returns UNABLE TO VERIFY for invalid domain input', async () => {
    const result = await inspectDomain('not a domain!!');
    expect(result.verdict).toBe('UNABLE TO VERIFY');
    expect(result.checks.some((c) => c.id === 'domain_syntax_error')).toBe(true);
  });

  it('blocks private/local domain names as MALICIOUS', async () => {
    const result = await inspectDomain('internal.localhost');
    expect(result.verdict).toBe('MALICIOUS');
    expect(result.checks.some((c) => c.id === 'ssrf_restriction')).toBe(true);
  });

  it('flags suspicious hyphenated brand-lookalike domains as SUSPICIOUS', async () => {
    const result = await inspectDomain('paypal-secure-verify-login.example');
    expect(result.verdict).toBe('SUSPICIOUS');
    expect(result.checks.some((c) => c.id === 'domain_brand_lookalike' || c.id === 'suspicious_domain_structure')).toBe(true);
  });

  it('inspects legitimate domains cleanly', async () => {
    const result = await inspectDomain('https://wikipedia.org/wiki/Main_Page');
    expect(result.sanitizedInput).toBe('wikipedia.org');
    expect(result.verdict).toBe('LIKELY SAFE');
  });
});
