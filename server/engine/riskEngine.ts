import type {
  VerdictType,
  RiskLevel,
  ProviderFinding,
  SecurityCheckItem,
  UserExplanation,
  VerificationSummary,
} from '../types/index.ts';

export interface EvaluationInput {
  providers: ProviderFinding[];
  checks: SecurityCheckItem[];
  targetType: 'url' | 'qr' | 'email' | 'domain';
  targetIdentifier: string;
  requireExternalVerification?: boolean;
}

export interface EvaluationResult {
  verdict: VerdictType;
  riskLevel: RiskLevel;
  verdictDescription: string;
  explanation: UserExplanation;
  verificationSummary: VerificationSummary;
}

function buildVerificationLimitations(
  targetType: EvaluationInput['targetType'],
  unavailableProvidersCount: number,
  totalProvidersCount: number,
  checks: SecurityCheckItem[]
): string {
  const notes: string[] = [];

  if (totalProvidersCount > 0 && unavailableProvidersCount === totalProvidersCount) {
    notes.push(
      'External threat databases could not be reached during this check, so this target could not be verified against live threat feeds.'
    );
  } else if (unavailableProvidersCount > 0) {
    notes.push(
      `${unavailableProvidersCount} external verification source${unavailableProvidersCount > 1 ? 's were' : ' was'} temporarily unavailable during this scan, so coverage may be partial.`
    );
  }

  if (targetType === 'email') {
    const missingAuth = checks.some((c) => c.id === 'email_auth_unavailable');
    if (missingAuth) {
      notes.push(
        'Because this message was checked from pasted text without original email headers, sender authentication (SPF, DKIM, DMARC) could not be verified.'
      );
    }
    const attachmentMetaOnly = checks.some((c) => c.id === 'attachment_info');
    if (attachmentMetaOnly) {
      notes.push(
        'Attachment checks inspect filenames and types only and do not deep-scan file contents.'
      );
    }
  }

  if (notes.length === 0) {
    notes.push(
      'Automated checks reflect currently known threats and observable patterns. Newly created phishing pages or targeted scams may not yet appear in security databases.'
    );
  }

  return notes.join(' ');
}

function buildMainFindings(providers: ProviderFinding[], checks: SecurityCheckItem[]): string[] {
  const findings: string[] = [];

  const maliciousProviders = providers.filter((p) => p.status === 'malicious');
  const suspiciousProviders = providers.filter((p) => p.status === 'suspicious');
  const cleanProviders = providers.filter((p) => p.status === 'clean');

  if (maliciousProviders.length > 0) {
    findings.push(
      `Threat Intelligence: Confirmed malicious threat indicators were reported across ${maliciousProviders.length} active threat database${maliciousProviders.length > 1 ? 's' : ''}.`
    );
  } else if (suspiciousProviders.length > 0) {
    findings.push(
      `Threat Intelligence: Concerning reputation activity was flagged by ${suspiciousProviders.length} external security check${suspiciousProviders.length > 1 ? 's' : ''}.`
    );
  } else if (cleanProviders.length > 0) {
    findings.push(
      `Threat Intelligence: ${cleanProviders.length} external threat verification check${cleanProviders.length > 1 ? 's' : ''} found no known malicious records.`
    );
  }

  const prioritizedChecks = [
    ...checks.filter((c) => c.status === 'failed'),
    ...checks.filter((c) => c.status === 'warning'),
    ...checks.filter((c) => c.status === 'passed'),
  ];

  for (const check of prioritizedChecks.slice(0, 4)) {
    const prefix =
      check.evidenceType === 'threat_intel'
        ? 'Threat Intelligence'
        : check.evidenceType === 'verification'
        ? 'Verification Check'
        : 'Heuristic Observation';
    findings.push(`${prefix}: ${check.title} — ${check.summary}`);
  }

  return findings;
}

export function evaluateRisk(input: EvaluationInput): EvaluationResult {
  const { providers, checks, targetType } = input;

  const maliciousProviders = providers.filter((p) => p.status === 'malicious');
  const suspiciousProviders = providers.filter((p) => p.status === 'suspicious');
  const cleanProviders = providers.filter((p) => p.status === 'clean');
  const availableProviders = [...maliciousProviders, ...suspiciousProviders, ...cleanProviders];
  const unavailableProviders = providers.filter(
    (p) => p.status === 'unconfigured' || p.status === 'unavailable' || p.status === 'error'
  );

  const failedChecks = checks.filter((c) => c.status === 'failed');
  const warningChecks = checks.filter((c) => c.status === 'warning');
  const passedChecks = checks.filter((c) => c.status === 'passed');

  const verificationSummary: VerificationSummary = {
    completedChecks: availableProviders.length + passedChecks.length,
    unavailableChecks: unavailableProviders.length,
    confirmedThreats: maliciousProviders.length + failedChecks.length,
  };

  const verificationLimitations = buildVerificationLimitations(
    targetType,
    unavailableProviders.length,
    providers.length,
    checks
  );

  const mainFindings = buildMainFindings(providers, checks);

  // 1. MALICIOUS: Reliable threat intelligence match or critical security failure
  if (maliciousProviders.length > 0 || failedChecks.length > 0) {
    const overallAssessment =
      maliciousProviders.length > 0
        ? 'Reliable threat intelligence confirms this target is associated with phishing, malware, or dangerous activity.'
        : `Critical deceptive or unsafe behavior was detected (${failedChecks[0]?.title || 'high-severity security failure'}).`;

    return {
      verdict: 'MALICIOUS',
      riskLevel: 'critical',
      verdictDescription: 'Reliable evidence of malicious activity was detected. Do not proceed.',
      verificationSummary,
      explanation: {
        overallAssessment,
        mainFindings,
        whyProduced:
          maliciousProviders.length > 0
            ? 'Active threat intelligence checks matched this destination against known phishing or malware records.'
            : 'Our inspection identified concrete deceptive patterns or hazardous elements commonly used to steal credentials or infect devices.',
        recommendedAction:
          'Do not open this link, scan or visit the destination, reply to the message, download attachments, or enter any personal or financial details.',
        verificationLimitations,
      },
    };
  }

  // 2. SUSPICIOUS: Warning signs, brand lookalikes, shorteners, redirects, urgency cues, or elevated reputation risk
  if (warningChecks.length > 0 || suspiciousProviders.length > 0) {
    const warningTitles = warningChecks.slice(0, 2).map((w) => w.title).join(' and ');
    const overallAssessment =
      warningChecks.length > 0
        ? `Concerning warning indicators were observed (${warningTitles}), so caution is strongly advised.`
        : 'External reputation checks returned concerning signals that require extra caution.';

    return {
      verdict: 'SUSPICIOUS',
      riskLevel: 'medium',
      verdictDescription: 'Warning indicators or concerning evidence were found. Verify independently before trusting.',
      verificationSummary,
      explanation: {
        overallAssessment,
        mainFindings,
        whyProduced:
          'Although no definitive blacklist match confirmed active malware, structural or behavioral warning signs typical of impersonation or phishing scams were detected.',
        recommendedAction:
          'Do not sign in or share sensitive information here. If this claims to be from a known company or bank, open a new browser tab and visit their official website directly.',
        verificationLimitations,
      },
    };
  }

  // 3. UNABLE TO VERIFY: Insufficient evidence or external verification services unavailable/failed
  const needsExternalChecks =
    input.requireExternalVerification ?? (targetType === 'url' || targetType === 'qr' || targetType === 'domain');

  const noExternalEvidence = providers.length > 0 && availableProviders.length === 0;
  const noChecksAtAll = availableProviders.length === 0 && passedChecks.length === 0;

  if (noChecksAtAll || (needsExternalChecks && noExternalEvidence)) {
    return {
      verdict: 'UNABLE TO VERIFY',
      riskLevel: 'unknown',
      verdictDescription: 'Insufficient evidence or unavailable verification checks prevented a reliable safety determination.',
      verificationSummary,
      explanation: {
        overallAssessment:
          'We could not gather enough verified threat data to confirm whether this target is safe or dangerous.',
        mainFindings,
        whyProduced:
          'External threat verification services were unavailable or did not return sufficient evidence, and absence of proof is never treated as proof of safety.',
        recommendedAction:
          'Treat this item with caution. Avoid entering passwords, payment details, or personal information until you can confirm its authenticity through a trusted source.',
        verificationLimitations,
      },
    };
  }

  // 4. LIKELY SAFE: Available checks succeeded and found no significant threat indicators
  return {
    verdict: 'LIKELY SAFE',
    riskLevel: 'low',
    verdictDescription: 'Available checks found no significant threat indicators. Always stay alert online.',
    verificationSummary,
    explanation: {
      overallAssessment:
        'Available threat checks and structural inspections found no known malicious activity or deceptive patterns.',
      mainFindings,
      whyProduced:
        'Completed threat intelligence lookups and structural checks found no blacklists, impersonation tricks, or dangerous indicators.',
      recommendedAction:
        'You can proceed with normal caution. Always double-check the address bar before entering passwords or financial details.',
      verificationLimitations,
    },
  };
}
