import type {
  ProviderFinding,
  RiskCategory,
  RiskLevel,
  ScoreBreakdownSummary,
  ScoreEvidenceItem,
  SecurityCheckItem,
  UserExplanation,
  VerificationSummary,
  VerdictType,
  WebsiteSecurityAnalysis,
} from '../types/index.ts';

export interface EvaluationInput {
  providers: ProviderFinding[];
  checks: SecurityCheckItem[];
  targetType: 'url' | 'qr' | 'email' | 'domain';
  targetIdentifier: string;
  requireExternalVerification?: boolean;
  websiteSecurity?: WebsiteSecurityAnalysis;
}

export interface EvaluationResult {
  verdict: VerdictType;
  riskLevel: RiskLevel;
  riskScore: number | null;
  riskCategory: RiskCategory;
  scoreBreakdown: ScoreBreakdownSummary;
  verdictDescription: string;
  explanation: UserExplanation;
  verificationSummary: VerificationSummary;
}

export function mapScoreToCategory(score: number): Exclude<RiskCategory, 'Unable to Verify'> {
  if (score <= 20) return 'Low Risk';
  if (score <= 40) return 'Moderate Risk';
  if (score <= 70) return 'High Risk';
  return 'Critical Risk';
}

const FORMULA_NOTE =
  'Weighted score (0–100) prioritizes confirmed threat intelligence and deceptive behavior first, followed by HTTPS/TLS integrity and capped HTTP header/cookie hardening deductions. It reflects observable evidence, not a statistical probability of attack.';

// Summary wrapper check IDs that mirror underlying provider/header/cookie items directly scored below
const SUMMARY_WRAPPER_IDS = new Set([
  'threat_intel_match',
  'threat_intel_suspicious',
  'threat_intel_clean',
  'threat_intel_unavailable',
  'domain_threat_match',
  'domain_threat_suspicious',
  'domain_threat_clean',
  'domain_threat_unavailable',
  'security_headers_misconfigured',
  'security_headers_missing',
  'security_headers_strong',
  'security_headers_unavailable',
  'cookies_weak_attributes',
  'cookies_hardened',
]);

const CONFIG_ONLY_CHECK_IDS = new Set([
  'http_no_https_redirect',
  'tls_expiring_soon',
  'mixed_content_passive',
  'security_headers_misconfigured',
  'security_headers_missing',
  'cookies_weak_attributes',
]);

const HEADER_WEIGHTS: Record<string, { missing: number; misconfigured: number }> = {
  'Strict-Transport-Security': { missing: 4, misconfigured: 3 },
  'Content-Security-Policy': { missing: 4, misconfigured: 4 },
  'X-Frame-Options': { missing: 3, misconfigured: 3 },
  'X-Content-Type-Options': { missing: 3, misconfigured: 3 },
  'Referrer-Policy': { missing: 2, misconfigured: 2 },
  'Permissions-Policy': { missing: 2, misconfigured: 2 },
  'Cross-Origin-Opener-Policy': { missing: 2, misconfigured: 2 },
};

const MAX_HEADER_PENALTY = 20;
const MAX_COOKIE_PENALTY = 10;
const MAX_TRANSPORT_PENALTY = 35;

function computeCheckCounts(
  providers: ProviderFinding[],
  checks: SecurityCheckItem[],
  websiteSecurity?: WebsiteSecurityAnalysis
): {
  passedCount: number;
  warningCount: number;
  failedCount: number;
  notCheckedCount: number;
} {
  let passedCount = 0;
  let warningCount = 0;
  let failedCount = 0;
  let notCheckedCount = 0;

  // 1. Direct non-wrapper security checks
  for (const c of checks) {
    if (SUMMARY_WRAPPER_IDS.has(c.id)) continue;
    if (c.status === 'passed') passedCount++;
    else if (c.status === 'warning') warningCount++;
    else if (c.status === 'failed') failedCount++;
    else if (c.status === 'unavailable') notCheckedCount++;
  }

  // 2. External threat intelligence providers
  for (const p of providers) {
    if (p.status === 'clean') passedCount++;
    else if (p.status === 'suspicious') warningCount++;
    else if (p.status === 'malicious') failedCount++;
    else notCheckedCount++;
  }

  // 3. Individual HTTP headers & cookies (when Website Security Analysis ran)
  if (websiteSecurity) {
    for (const h of websiteSecurity.headers) {
      if (h.status === 'detected') passedCount++;
      else if (h.status === 'missing' || h.status === 'misconfigured') warningCount++;
      else notCheckedCount++;
    }
    if (websiteSecurity.cookies.inspected) {
      for (const ck of websiteSecurity.cookies.cookies) {
        if (ck.status === 'passed') passedCount++;
        else if (ck.status === 'warning') warningCount++;
        else if (ck.status === 'failed') failedCount++;
      }
    }
  }

  return { passedCount, warningCount, failedCount, notCheckedCount };
}

function buildRiskScoreDetails(input: EvaluationInput): {
  rawScore: number;
  evidence: ScoreEvidenceItem[];
} {
  const { providers, checks, websiteSecurity } = input;
  const evidence: ScoreEvidenceItem[] = [];
  const countedKeys = new Set<string>();
  let totalPoints = 0;

  const addPoints = (item: ScoreEvidenceItem) => {
    if (item.points <= 0) return;
    totalPoints += item.points;
    evidence.push(item);
  };

  // 1. External Threat Intelligence (Heaviest weight, deduplicated)
  const maliciousProviders = providers.filter((p) => p.status === 'malicious');
  const suspiciousProviders = providers.filter((p) => p.status === 'suspicious');

  if (maliciousProviders.length > 0) {
    const extraCount = maliciousProviders.length - 1;
    const pts = Math.min(87, 75 + extraCount * 6);
    countedKeys.add('threat_intel_malicious');
    addPoints({
      id: 'threat_intel_malicious',
      label: `Confirmed Malicious Threat Match (${maliciousProviders.length} source${maliciousProviders.length > 1 ? 's' : ''})`,
      category: 'threat_intel',
      points: pts,
      reason: `Active threat intelligence (${maliciousProviders.map((p) => p.name).join(', ')}) confirmed malicious activity.`,
    });
  } else if (suspiciousProviders.length > 0) {
    const pts = Math.min(36, 28 + (suspiciousProviders.length - 1) * 6);
    countedKeys.add('threat_intel_suspicious');
    addPoints({
      id: 'threat_intel_suspicious',
      label: `Elevated Threat Reputation (${suspiciousProviders.length} source${suspiciousProviders.length > 1 ? 's' : ''})`,
      category: 'threat_intel',
      points: pts,
      reason: `External reputation checks (${suspiciousProviders.map((p) => p.name).join(', ')}) reported suspicious signals.`,
    });
  }

  // 2. Critical Failed Checks (SSRF, Deceptive @ trick, dangerous attachments, link spoofing)
  const failedNonWrapper = checks.filter(
    (c) => c.status === 'failed' && !SUMMARY_WRAPPER_IDS.has(c.id) && !c.id.endsWith('_syntax_error') && c.id !== 'syntax_validation'
  );
  let criticalPenaltySum = 0;
  for (const fc of failedNonWrapper) {
    // Avoid double-counting embedded malicious links when synthetic provider already counted
    if (fc.id.startsWith('malicious_link_') && countedKeys.has('threat_intel_malicious')) continue;

    const pts = criticalPenaltySum === 0 ? 74 : Math.min(85 - criticalPenaltySum, 8);
    if (pts > 0) {
      criticalPenaltySum += pts;
      addPoints({
        id: fc.id,
        label: fc.title,
        category: input.targetType === 'email' ? 'email' : 'domain_url',
        points: pts,
        reason: fc.summary,
      });
    }
  }

  // 3. Transport, HTTPS/TLS & Mixed Content (Deduplicated & Bounded to MAX_TRANSPORT_PENALTY)
  let transportPoints = 0;
  const addTransport = (id: string, label: string, points: number, reason: string) => {
    if (countedKeys.has(id)) return;
    const allowed = Math.min(points, MAX_TRANSPORT_PENALTY - transportPoints);
    if (allowed <= 0) return;
    countedKeys.add(id);
    transportPoints += allowed;
    addPoints({ id, label, category: 'transport', points: allowed, reason });
  };

  const hasNoHttps = checks.some((c) => c.id === 'no_https') || (websiteSecurity ? !websiteSecurity.tlsHttps.httpsUsed : false);
  const hasTlsInvalid = checks.some((c) => c.id === 'tls_invalid');
  const hasTlsExpiringSoon = checks.some((c) => c.id === 'tls_expiring_soon');
  const hasHttpDowngrade = checks.some((c) => c.id === 'redirect_http_downgrade' || c.id === 'domain_redirect_downgrade');
  const hasNoHttpsRedirect = checks.some((c) => c.id === 'http_no_https_redirect');
  const hasActiveMixed = checks.some((c) => c.id === 'mixed_content_active');
  const hasPassiveMixed = checks.some((c) => c.id === 'mixed_content_passive');

  if (hasNoHttps) {
    addTransport(
      'transport_no_https',
      'Unencrypted HTTP Connection',
      20,
      'Website traffic over plain HTTP is not encrypted with TLS.'
    );
  } else if (hasTlsInvalid) {
    addTransport(
      'transport_tls_invalid',
      'Invalid or Untrusted TLS Certificate',
      24,
      'HTTPS certificate validation failed or could not be trusted.'
    );
  } else if (hasTlsExpiringSoon) {
    addTransport(
      'transport_tls_expiring',
      'TLS Certificate Expiring Soon',
      6,
      'TLS certificate expires within 14 days.'
    );
  }

  if (hasHttpDowngrade) {
    addTransport(
      'transport_downgrade',
      'HTTPS-to-HTTP Downgrade Redirect',
      22,
      'Destination redirects from encrypted HTTPS to unencrypted HTTP.'
    );
  } else if (!hasNoHttps && hasNoHttpsRedirect) {
    addTransport(
      'transport_no_http_redirect',
      'Plain HTTP Does Not Redirect to HTTPS',
      6,
      'Visiting the site over plain http:// did not automatically upgrade to https://.'
    );
  }

  if (hasActiveMixed) {
    addTransport(
      'transport_active_mixed',
      'Active Mixed HTTP Content',
      14,
      'Active scripts, frames, or forms load over unencrypted HTTP inside an HTTPS page.'
    );
  } else if (hasPassiveMixed) {
    addTransport(
      'transport_passive_mixed',
      'Passive Mixed HTTP Content',
      4,
      'Passive stylesheets or media assets load over HTTP inside an HTTPS page.'
    );
  }

  // 4. HTTP Security Headers (Proportionate, Bounded to MAX_HEADER_PENALTY = 20)
  if (websiteSecurity && websiteSecurity.httpResponseObserved) {
    let headerPenaltyTotal = 0;
    const missingNames: string[] = [];
    const misconfiguredNames: string[] = [];

    for (const header of websiteSecurity.headers) {
      const weights = HEADER_WEIGHTS[header.headerName] || { missing: 2, misconfigured: 2 };
      if (header.status === 'missing') {
        headerPenaltyTotal += weights.missing;
        missingNames.push(header.headerName);
      } else if (header.status === 'misconfigured') {
        headerPenaltyTotal += weights.misconfigured;
        misconfiguredNames.push(header.headerName);
      }
    }

    const boundedHeaderPenalty = Math.min(MAX_HEADER_PENALTY, headerPenaltyTotal);
    if (boundedHeaderPenalty > 0) {
      const parts: string[] = [];
      if (misconfiguredNames.length > 0) parts.push(`misconfigured: ${misconfiguredNames.join(', ')}`);
      if (missingNames.length > 0) parts.push(`missing: ${missingNames.join(', ')}`);
      addPoints({
        id: 'http_security_headers',
        label: `HTTP Security Header Hardening (${misconfiguredNames.length} weak, ${missingNames.length} missing)`,
        category: 'headers',
        points: boundedHeaderPenalty,
        reason: `Configuration hardening deductions (capped at ${MAX_HEADER_PENALTY} pts) for ${parts.join('; ')}.`,
      });
    }
  }

  // 5. Observable Cookie Security (Deduplicated by missing attribute class, Bounded to MAX_COOKIE_PENALTY = 10)
  if (websiteSecurity && websiteSecurity.cookies.inspected && websiteSecurity.cookies.cookieCount > 0) {
    const cookiesWithIssues = websiteSecurity.cookies.cookies;
    const missingSecure = websiteSecurity.tlsHttps.httpsUsed && cookiesWithIssues.some((c) => !c.secure);
    const missingHttpOnly = cookiesWithIssues.some((c) => !c.httpOnly);
    const sameSiteNoneInsecure = cookiesWithIssues.some((c) => c.sameSite === 'None' && !c.secure);
    const missingOrInvalidSameSite = cookiesWithIssues.some((c) => c.sameSite === 'Missing' || c.sameSite === 'Invalid');

    let cookiePts = 0;
    const cookieReasons: string[] = [];
    if (missingSecure) {
      cookiePts += 4;
      cookieReasons.push('Secure');
    }
    if (missingHttpOnly) {
      cookiePts += 3;
      cookieReasons.push('HttpOnly');
    }
    if (sameSiteNoneInsecure) {
      cookiePts += 5;
      cookieReasons.push('SameSite=None without Secure');
    } else if (missingOrInvalidSameSite) {
      cookiePts += 2;
      cookieReasons.push('SameSite');
    }

    const boundedCookiePts = Math.min(MAX_COOKIE_PENALTY, cookiePts);
    if (boundedCookiePts > 0) {
      addPoints({
        id: 'cookie_security_attributes',
        label: 'Observable Cookie Security Flags Missing',
        category: 'cookies',
        points: boundedCookiePts,
        reason: `Set-Cookie response header(s) lack recommended attributes: ${cookieReasons.join(', ')}.`,
      });
    }
  }

  // 6. Behavioral, Domain, URL & Email Warning Checks (Deduplicated)
  const HEURISTIC_WEIGHTS: Record<string, { points: number; category: ScoreEvidenceItem['category'] }> = {
    brand_impersonation: { points: 30, category: 'domain_url' },
    domain_brand_lookalike: { points: 30, category: 'domain_url' },
    new_domain: { points: 24, category: 'domain_url' },
    homoglyph_punycode: { points: 24, category: 'domain_url' },
    domain_homoglyph: { points: 24, category: 'domain_url' },
    ip_hostname: { points: 25, category: 'domain_url' },
    url_shortener: { points: 16, category: 'domain_url' },
    cross_domain_redirect: { points: 16, category: 'domain_url' },
    domain_cross_redirect: { points: 16, category: 'domain_url' },
    custom_port: { points: 14, category: 'domain_url' },
    excessive_subdomains: { points: 12, category: 'domain_url' },
    suspicious_domain_structure: { points: 12, category: 'domain_url' },
    dns_unresolved: { points: 15, category: 'domain_url' },
    reply_to_mismatch: { points: 22, category: 'email' },
    urgency_manipulation: { points: 26, category: 'email' },
    urgency_indicator: { points: 18, category: 'email' },
    ai_language_caution: { points: 16, category: 'email' },
  };

  for (const check of checks) {
    if (check.status !== 'warning') continue;
    if (SUMMARY_WRAPPER_IDS.has(check.id)) continue;
    if (
      check.id === 'no_https' ||
      check.id === 'tls_invalid' ||
      check.id === 'tls_expiring_soon' ||
      check.id === 'redirect_http_downgrade' ||
      check.id === 'domain_redirect_downgrade' ||
      check.id === 'http_no_https_redirect' ||
      check.id === 'mixed_content_active' ||
      check.id === 'mixed_content_passive'
    ) {
      continue;
    }

    if (check.id.startsWith('suspicious_link_') && countedKeys.has('threat_intel_suspicious')) {
      continue;
    }

    const mapped = HEURISTIC_WEIGHTS[check.id];
    const pts = mapped ? mapped.points : 15;
    const cat = mapped ? mapped.category : input.targetType === 'email' ? 'email' : 'domain_url';

    // Deduplicate brand/homoglyph across domain/url naming
    const dedupeKey = check.id.replace(/^domain_/, '');
    if (countedKeys.has(dedupeKey)) continue;
    countedKeys.add(dedupeKey);

    addPoints({
      id: check.id,
      label: check.title,
      category: cat,
      points: pts,
      reason: check.summary,
    });
  }

  return {
    rawScore: Math.max(0, Math.min(100, Math.round(totalPoints))),
    evidence,
  };
}

function buildVerificationLimitations(
  targetType: EvaluationInput['targetType'],
  unavailableProvidersCount: number,
  totalProvidersCount: number,
  checks: SecurityCheckItem[],
  websiteSecurity?: WebsiteSecurityAnalysis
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

  if (websiteSecurity && !websiteSecurity.httpResponseObserved) {
    notes.push(
      'Live HTTP response headers and cookies could not be retrieved from the destination server during this inspection.'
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
      'Automated checks reflect currently known threats and observable HTTP/DNS configuration at scan time. This is not a penetration test and does not guarantee absence of all vulnerabilities.'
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

  for (const check of prioritizedChecks.slice(0, 5)) {
    const prefix =
      check.evidenceType === 'threat_intel'
        ? 'Threat Intelligence'
        : check.evidenceType === 'configuration'
        ? 'Security Configuration'
        : check.evidenceType === 'verification'
        ? 'Verification Check'
        : 'Heuristic Observation';
    findings.push(`${prefix}: ${check.title} — ${check.summary}`);
  }

  return findings;
}

export function evaluateRisk(input: EvaluationInput): EvaluationResult {
  const { providers, checks, targetType, websiteSecurity } = input;

  const maliciousProviders = providers.filter((p) => p.status === 'malicious');
  const suspiciousProviders = providers.filter((p) => p.status === 'suspicious');
  const cleanProviders = providers.filter((p) => p.status === 'clean');
  const availableProviders = [...maliciousProviders, ...suspiciousProviders, ...cleanProviders];
  const unavailableProviders = providers.filter(
    (p) => p.status === 'unconfigured' || p.status === 'unavailable' || p.status === 'error'
  );

  const failedChecks = checks.filter((c) => c.status === 'failed');
  // Security-hardening configuration notices (like missing optional headers) do not trigger SUSPICIOUS verdict on clean domains
  const behavioralWarningChecks = checks.filter(
    (c) => c.status === 'warning' && !CONFIG_ONLY_CHECK_IDS.has(c.id)
  );
  const passedChecks = checks.filter((c) => c.status === 'passed');

  const counts = computeCheckCounts(providers, checks, websiteSecurity);
  const scoreDetails = buildRiskScoreDetails(input);

  const verificationSummary: VerificationSummary = {
    completedChecks: counts.passedCount + counts.warningCount + counts.failedCount,
    unavailableChecks: counts.notCheckedCount,
    confirmedThreats: maliciousProviders.length + failedChecks.length,
  };

  const verificationLimitations = buildVerificationLimitations(
    targetType,
    unavailableProviders.length,
    providers.length,
    checks,
    websiteSecurity
  );

  const coverageNote =
    counts.notCheckedCount > 0
      ? `${counts.notCheckedCount} check${counts.notCheckedCount > 1 ? 's were' : ' was'} unavailable or not checked; unverified items do not count as safe.`
      : undefined;

  const mainFindings = buildMainFindings(providers, checks);

  // 1. MALICIOUS: Reliable threat intelligence match or critical security failure
  if (maliciousProviders.length > 0 || failedChecks.length > 0) {
    const score = Math.max(71, scoreDetails.rawScore);
    const overallAssessment =
      maliciousProviders.length > 0
        ? 'Reliable threat intelligence confirms this target is associated with phishing, malware, or dangerous activity.'
        : `Critical deceptive or unsafe behavior was detected (${failedChecks[0]?.title || 'high-severity security failure'}).`;

    return {
      verdict: 'MALICIOUS',
      riskLevel: 'critical',
      riskScore: score,
      riskCategory: mapScoreToCategory(score),
      scoreBreakdown: {
        ...counts,
        coverageNote,
        formulaNote: FORMULA_NOTE,
        evidence: scoreDetails.evidence,
      },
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

  // 2. SUSPICIOUS: Warning signs, broken TLS, unencrypted HTTP, brand lookalikes, shorteners, redirects, urgency cues
  if (behavioralWarningChecks.length > 0 || suspiciousProviders.length > 0) {
    const warningTitles = behavioralWarningChecks.slice(0, 2).map((w) => w.title).join(' and ');
    const overallAssessment =
      behavioralWarningChecks.length > 0
        ? `Concerning warning indicators were observed (${warningTitles}), so caution is strongly advised.`
        : 'External reputation checks returned concerning signals that require extra caution.';

    const score = Math.max(21, scoreDetails.rawScore);

    return {
      verdict: 'SUSPICIOUS',
      riskLevel: 'medium',
      riskScore: score,
      riskCategory: mapScoreToCategory(score),
      scoreBreakdown: {
        ...counts,
        coverageNote,
        formulaNote: FORMULA_NOTE,
        evidence: scoreDetails.evidence,
      },
      verdictDescription: 'Warning indicators or concerning evidence were found. Verify independently before trusting.',
      verificationSummary,
      explanation: {
        overallAssessment,
        mainFindings,
        whyProduced:
          'Although no definitive blacklist match confirmed active malware, structural, transport, or behavioral warning signs requiring caution were detected.',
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
      riskScore: null,
      riskCategory: 'Unable to Verify',
      scoreBreakdown: {
        ...counts,
        coverageNote:
          coverageNote ||
          'External verification sources were unavailable, so a reliable numeric risk score cannot be established.',
        formulaNote: FORMULA_NOTE,
        evidence: scoreDetails.evidence,
      },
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
  const safeScore = scoreDetails.rawScore;
  return {
    verdict: 'LIKELY SAFE',
    riskLevel: 'low',
    riskScore: safeScore,
    riskCategory: mapScoreToCategory(safeScore),
    scoreBreakdown: {
      ...counts,
      coverageNote,
      formulaNote: FORMULA_NOTE,
      evidence: scoreDetails.evidence,
    },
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
