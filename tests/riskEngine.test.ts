import { describe, it, expect } from 'vitest';
import { evaluateRisk } from '../server/engine/riskEngine.ts';
import type { ProviderFinding, SecurityCheckItem } from '../server/types/index.ts';

describe('Risk Engine - 4-Category Verdict System', () => {
  it('returns MALICIOUS when any threat intelligence provider confirms malicious activity', () => {
    const providers: ProviderFinding[] = [
      {
        provider: 'google_web_risk',
        name: 'Google Web Risk',
        status: 'malicious',
        threatType: 'SOCIAL_ENGINEERING',
      },
      {
        provider: 'urlhaus',
        name: 'URLhaus',
        status: 'clean',
      },
    ];

    const result = evaluateRisk({
      providers,
      checks: [],
      targetType: 'url',
      targetIdentifier: 'malicious-domain.example',
    });

    expect(result.verdict).toBe('MALICIOUS');
    expect(result.riskLevel).toBe('critical');
    expect(result.explanation.overallAssessment).toBeTruthy();
    expect(result.explanation.whyProduced).toBeTruthy();
    expect(result.explanation.recommendedAction).toBeTruthy();
    expect(result.explanation.verificationLimitations).toBeTruthy();
  });

  it('returns MALICIOUS when a critical security check fails (e.g. @ trick or executable attachment)', () => {
    const checks: SecurityCheckItem[] = [
      {
        id: 'userinfo_trick',
        title: 'Deceptive @ Symbol Detected',
        status: 'failed',
        evidenceType: 'heuristic',
        summary: 'Deception trick used to disguise true host.',
      },
    ];

    const result = evaluateRisk({
      providers: [],
      checks,
      targetType: 'url',
      targetIdentifier: 'deceptive-site.example',
    });

    expect(result.verdict).toBe('MALICIOUS');
    expect(result.riskLevel).toBe('critical');
  });

  it('returns SUSPICIOUS when warning indicators exist', () => {
    const checks: SecurityCheckItem[] = [
      {
        id: 'brand_impersonation',
        title: 'Potential Brand Impersonation',
        status: 'warning',
        evidenceType: 'heuristic',
        summary: 'Mentioning PayPal on an unrelated domain.',
      },
      {
        id: 'homoglyph',
        title: 'Lookalike Domain',
        status: 'warning',
        evidenceType: 'heuristic',
        summary: 'Contains Cyrillic lookalike letters.',
      },
    ];

    const result = evaluateRisk({
      providers: [{ provider: 'urlhaus', name: 'URLhaus', status: 'clean' }],
      checks,
      targetType: 'url',
      targetIdentifier: 'lookalike.example',
    });

    expect(result.verdict).toBe('SUSPICIOUS');
    expect(result.riskLevel).toBe('medium');
  });

  it('returns LIKELY SAFE when active checks succeed with zero threats and notes partial limitations if a source was unavailable', () => {
    const providers: ProviderFinding[] = [
      { provider: 'virustotal', name: 'VirusTotal', status: 'clean' },
      { provider: 'urlhaus', name: 'URLhaus', status: 'clean' },
      { provider: 'google_web_risk', name: 'Google Web Risk', status: 'unavailable' },
    ];
    const checks: SecurityCheckItem[] = [
      { id: 'syntax', title: 'URL Syntax', status: 'passed', evidenceType: 'heuristic', summary: 'Standard format.' },
      { id: 'dns', title: 'DNS Resolution', status: 'passed', evidenceType: 'verification', summary: 'Public IP resolved.' },
    ];

    const result = evaluateRisk({
      providers,
      checks,
      targetType: 'url',
      targetIdentifier: 'wikipedia.org',
    });

    expect(result.verdict).toBe('LIKELY SAFE');
    expect(result.riskLevel).toBe('low');
    expect(result.explanation.verificationLimitations).toContain('temporarily unavailable');
  });

  it('NEVER marks target LIKELY SAFE when all external verification providers are unavailable or failed', () => {
    const providers: ProviderFinding[] = [
      { provider: 'google_web_risk', name: 'Google Web Risk', status: 'unavailable' },
      { provider: 'virustotal', name: 'VirusTotal', status: 'unavailable' },
      { provider: 'urlhaus', name: 'URLhaus', status: 'error' },
    ];
    const checks: SecurityCheckItem[] = [
      { id: 'domain_format', title: 'Domain Format', status: 'passed', evidenceType: 'heuristic', summary: 'Valid syntax.' },
    ];

    const result = evaluateRisk({
      providers,
      checks,
      targetType: 'url',
      targetIdentifier: 'unknown-site.example',
      requireExternalVerification: true,
    });

    expect(result.verdict).toBe('UNABLE TO VERIFY');
    expect(result.riskLevel).toBe('unknown');
    expect(result.explanation.verificationLimitations).toContain('could not be reached');
  });
});
