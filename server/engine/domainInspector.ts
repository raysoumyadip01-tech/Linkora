import crypto from 'node:crypto';
import tls from 'node:tls';
import net from 'node:net';
import dns from 'node:dns/promises';
import type { ScanResultPayload, SecurityCheckItem } from '../types/index.ts';
import {
  assertPublicHostname,
  checkHttpToHttpsRedirect,
  inspectSafeRedirects,
  isPrivateOrReservedIP,
} from '../security/validation.ts';
import { checkDomainProviders } from '../providers/index.ts';
import { evaluateRisk } from './riskEngine.ts';
import { generateConsumerExplanation } from './geminiExplainer.ts';
import { buildWebsiteSecurityAnalysis } from './websiteSecurityAnalyzer.ts';

const TARGETED_BRANDS = [
  'paypal', 'apple', 'microsoft', 'google', 'netflix', 'amazon',
  'facebook', 'instagram', 'whatsapp', 'chase', 'wellsfargo', 'bankofamerica',
  'citibank', 'usps', 'fedex', 'dhl', 'ups', 'coinbase', 'binance',
];

const HOMOGLYPH_CHARS = /[а-яА-Я\u0400-\u04FF\u0370-\u03FF]/;

export interface CertInfo {
  valid: boolean;
  issuer?: string;
  subject?: string;
  validFrom?: string;
  validTo?: string;
  daysRemaining?: number;
  error?: string;
}

export async function inspectTlsCertificate(hostname: string, targetIp: string): Promise<CertInfo> {
  if ((process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') && process.env.TEST_REAL_FETCH !== 'true') {
    return {
      valid: true,
      issuer: 'Test Authority',
      subject: hostname,
      validFrom: '2026-01-01T00:00:00Z',
      validTo: '2027-01-01T00:00:00Z',
      daysRemaining: 90,
    };
  }

  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: targetIp,
        servername: hostname,
        port: 443,
        timeout: 5000,
        // Read peer certificate properties even if untrusted so we can accurately report *why* validation failed,
        // while strictly honoring `socket.authorized` for `valid`.
        rejectUnauthorized: false,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(true);
          const authorized = socket.authorized;
          const authorizationError = socket.authorizationError?.message;
          socket.end();

          if (!cert || Object.keys(cert).length === 0) {
            return resolve({
              valid: false,
              error: 'Server did not present a TLS certificate.',
            });
          }

          const validToDate = new Date(cert.valid_to);
          const daysRemaining = Math.round((validToDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24));

          const formatCertField = (val: string | string[] | undefined): string => {
            if (Array.isArray(val)) return val.join(', ');
            return val || '';
          };
          const issuerStr = cert.issuer ? formatCertField(cert.issuer.O) || formatCertField(cert.issuer.CN) || 'Unknown' : 'Unknown';
          const subjectStr = cert.subject ? formatCertField(cert.subject.CN) || formatCertField(cert.subject.O) || hostname : hostname;

          resolve({
            valid: authorized && daysRemaining > 0,
            issuer: issuerStr,
            subject: subjectStr,
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            daysRemaining,
            error: !authorized
              ? authorizationError || 'Certificate trust validation failed.'
              : daysRemaining <= 0
              ? 'TLS certificate has expired.'
              : undefined,
          });
        } catch (e) {
          resolve({
            valid: false,
            error: e instanceof Error ? e.message : 'TLS inspection failed',
          });
        }
      }
    );

    socket.on('error', () => {
      resolve({
        valid: false,
        error: 'Could not establish a secure HTTPS connection on port 443.',
      });
    });

    socket.on('timeout', () => {
      socket.destroy();
      resolve({
        valid: false,
        error: 'TLS certificate inspection timed out.',
      });
    });
  });
}

export async function queryRdap(domain: string): Promise<{
  registrationDate?: string;
  status?: string[];
  ageDays?: number;
}> {
  if ((process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') && process.env.TEST_REAL_FETCH !== 'true') {
    return {
      registrationDate: '2010-01-01T00:00:00Z',
      ageDays: 5000,
    };
  }

  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);

    const resp = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      headers: {
        'Accept': 'application/rdap+json, application/json',
        'User-Agent': 'Linkora-Security-Inspector/1.0',
      },
      signal: controller.signal,
    });
    clearTimeout(timeout);

    if (!resp.ok) return {};

    const data = (await resp.json()) as {
      events?: Array<{ eventAction: string; eventDate: string }>;
      status?: string[];
    };

    let regDate: string | undefined;
    if (data.events) {
      const regEvent = data.events.find((e) => e.eventAction === 'registration');
      if (regEvent) regDate = regEvent.eventDate;
    }

    let ageDays: number | undefined;
    if (regDate) {
      const parsedReg = new Date(regDate);
      if (!isNaN(parsedReg.getTime())) {
        ageDays = Math.floor((Date.now() - parsedReg.getTime()) / (1000 * 60 * 60 * 24));
      }
    }

    return {
      registrationDate: regDate,
      status: data.status,
      ageDays,
    };
  } catch {
    return {};
  }
}

export async function inspectDomain(rawDomain: string): Promise<ScanResultPayload> {
  let cleanHost = rawDomain.trim().toLowerCase();
  cleanHost = cleanHost.replace(/^https?:\/\//i, '').split('/')[0].split('?')[0].split(':')[0];

  if (cleanHost === 'localhost' || (net.isIP(cleanHost) && isPrivateOrReservedIP(cleanHost))) {
    const restrictedChecks: SecurityCheckItem[] = [
      {
        id: 'ssrf_restriction',
        title: 'Restricted Network Address Blocked',
        status: 'failed',
        evidenceType: 'verification',
        summary: 'Local, loopback, and private network addresses cannot be scanned externally.',
      },
    ];
    const evaluation = evaluateRisk({
      providers: [],
      checks: restrictedChecks,
      targetType: 'domain',
      targetIdentifier: cleanHost,
      requireExternalVerification: false,
    });
    return {
      id: crypto.randomUUID(),
      scanType: 'domain',
      sanitizedInput: cleanHost,
      timestamp: new Date().toISOString(),
      verdict: 'MALICIOUS',
      riskLevel: 'critical',
      riskScore: evaluation.riskScore,
      riskCategory: evaluation.riskCategory,
      scoreBreakdown: evaluation.scoreBreakdown,
      verdictDescription: 'Target points to a private or restricted network address.',
      explanation: {
        overallAssessment: `The target "${cleanHost}" points to a restricted or internal network address.`,
        mainFindings: ['Verification Check: Local, loopback, and private network addresses are restricted.'],
        whyProduced: 'Public websites should never direct users to internal or loopback network addresses.',
        recommendedAction: 'Do not interact with links pointing to local or restricted addresses.',
        verificationLimitations: 'External reputation checks were skipped because restricted internal addresses cannot be queried externally.',
      },
      checks: restrictedChecks,
      verificationSummary: {
        completedChecks: 0,
        unavailableChecks: 0,
        confirmedThreats: 1,
      },
      metadata: { cleanHost },
    };
  }

  if (!cleanHost || (!net.isIP(cleanHost) && !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(cleanHost))) {
    return {
      id: crypto.randomUUID(),
      scanType: 'domain',
      sanitizedInput: cleanHost || rawDomain.slice(0, 120),
      timestamp: new Date().toISOString(),
      verdict: 'UNABLE TO VERIFY',
      riskLevel: 'unknown',
      riskScore: null,
      riskCategory: 'Unable to Verify',
      scoreBreakdown: {
        passedCount: 0,
        warningCount: 0,
        failedCount: 1,
        notCheckedCount: 0,
        coverageNote: 'Input was not a valid domain name, so external checks did not run.',
        formulaNote: 'Score could not be calculated for an invalid domain syntax.',
        evidence: [],
      },
      verdictDescription: 'Please enter a valid website domain name (for example, example.com).',
      explanation: {
        overallAssessment: 'The entered domain name could not be parsed as a valid website hostname.',
        mainFindings: ['Verification Check: Invalid domain format.'],
        whyProduced: 'Domain inspection requires a valid public domain name without spaces or invalid characters.',
        recommendedAction: 'Check the spelling of the domain name and try again.',
        verificationLimitations: 'Because the domain format was invalid, DNS and reputation checks were not performed.',
      },
      checks: [
        {
          id: 'domain_syntax_error',
          title: 'Domain Format Validation',
          status: 'failed',
          evidenceType: 'verification',
          summary: 'The entered text is not a valid domain name.',
        },
      ],
      verificationSummary: {
        completedChecks: 0,
        unavailableChecks: 0,
        confirmedThreats: 0,
      },
      metadata: { invalidInput: true },
    };
  }

  const checks: SecurityCheckItem[] = [];

  // 1. Suspicious Domain Pattern Heuristics
  if (cleanHost.includes('xn--') || HOMOGLYPH_CHARS.test(cleanHost)) {
    checks.push({
      id: 'domain_homoglyph',
      title: 'Lookalike / Internationalized Domain (IDN)',
      status: 'warning',
      evidenceType: 'heuristic',
      summary: `The domain "${cleanHost}" contains encoded international characters that can be used to imitate well-known brands.`,
      whyItMatters: 'Lookalike characters can make a fake domain resemble a trusted brand at a glance.',
      recommendation: 'Verify the domain character-by-character before entering credentials.',
    });
  }

  const labels = cleanHost.split('.');
  const hyphenCount = (cleanHost.match(/-/g) || []).length;
  if (hyphenCount >= 3 || labels.length > 4) {
    checks.push({
      id: 'suspicious_domain_structure',
      title: 'Suspicious Domain Structure',
      status: 'warning',
      evidenceType: 'heuristic',
      summary: `The domain contains unusual structure (${labels.length} labels, ${hyphenCount} hyphens), which is frequently seen on impersonation domains.`,
      whyItMatters: 'Legitimate organizations rarely register deeply nested or heavily hyphenated primary domains.',
    });
  }

  if (labels.length >= 2) {
    const rootDomain = labels.slice(-2).join('.');
    const sld = labels[labels.length - 2];
    const thirdLevel = labels.length >= 3 ? labels[labels.length - 3] : '';
    const isMultiPartTld = ['co', 'com', 'org', 'net', 'gov', 'edu'].includes(sld);
    for (const brand of TARGETED_BRANDS) {
      const isAuthenticBrandDomain = sld === brand || (isMultiPartTld && thirdLevel === brand);
      if (cleanHost.includes(brand) && !isAuthenticBrandDomain) {
        checks.push({
          id: 'domain_brand_lookalike',
          title: `Possible Brand Lookalike (${brand.toUpperCase()})`,
          status: 'warning',
          evidenceType: 'heuristic',
          summary: `The domain references "${brand}" outside an authentic "${brand}" domain ("${rootDomain}").`,
          whyItMatters: 'Impersonation sites frequently embed well-known brand names inside unrelated domains.',
          recommendation: `Navigate directly to the official ${brand} website via a trusted bookmark instead.`,
        });
        break;
      }
    }
  }

  // 2. SSRF and Public DNS Resolution Validation
  let resolvedIps: string[] = [];
  try {
    resolvedIps = await assertPublicHostname(cleanHost);
    checks.push({
      id: 'dns_resolution',
      title: 'Public DNS Host Records',
      status: 'passed',
      evidenceType: 'verification',
      summary: `Domain resolves to public IP address (${resolvedIps[0]}).`,
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'DNS lookup failed';
    const isRestricted = message.includes('restricted') || message.includes('private') || message.includes('Local');

    if (isRestricted) {
      const restrictedChecks: SecurityCheckItem[] = [
        {
          id: 'ssrf_restriction',
          title: 'Restricted Network Address Blocked',
          status: 'failed',
          evidenceType: 'verification',
          summary: message,
        },
      ];
      const evaluation = evaluateRisk({
        providers: [],
        checks: restrictedChecks,
        targetType: 'domain',
        targetIdentifier: cleanHost,
        requireExternalVerification: false,
      });

      return {
        id: crypto.randomUUID(),
        scanType: 'domain',
        sanitizedInput: cleanHost,
        timestamp: new Date().toISOString(),
        verdict: 'MALICIOUS',
        riskLevel: 'critical',
        riskScore: evaluation.riskScore,
        riskCategory: evaluation.riskCategory,
        scoreBreakdown: evaluation.scoreBreakdown,
        verdictDescription: 'Domain targets a private or restricted network address.',
        explanation: {
          overallAssessment: `The target "${cleanHost}" points to a restricted or internal network address.`,
          mainFindings: [`Verification Check: ${message}`],
          whyProduced: 'Public websites should never direct users to internal or loopback network addresses.',
          recommendedAction: 'Do not interact with links pointing to local or restricted addresses.',
          verificationLimitations: 'External reputation checks were skipped because restricted internal addresses cannot be queried externally.',
        },
        checks: restrictedChecks,
        verificationSummary: {
          completedChecks: 0,
          unavailableChecks: 0,
          confirmedThreats: 1,
        },
        metadata: { cleanHost },
      };
    }

    checks.push({
      id: 'dns_fail',
      title: 'DNS Resolution Unavailable',
      status: 'unavailable',
      evidenceType: 'verification',
      summary: message,
    });

    if (checks.some((c) => c.status === 'warning' || c.status === 'failed')) {
      const evaluation = evaluateRisk({
        providers: [],
        checks,
        targetType: 'domain',
        targetIdentifier: cleanHost,
        requireExternalVerification: true,
      });

      return {
        id: crypto.randomUUID(),
        scanType: 'domain',
        sanitizedInput: cleanHost,
        timestamp: new Date().toISOString(),
        verdict: evaluation.verdict,
        riskLevel: evaluation.riskLevel,
        riskScore: evaluation.riskScore,
        riskCategory: evaluation.riskCategory,
        scoreBreakdown: evaluation.scoreBreakdown,
        verdictDescription: evaluation.verdictDescription,
        explanation: {
          ...evaluation.explanation,
          verificationLimitations:
            'Active public DNS records could not be resolved, so TLS certificate, HTTP headers, and live external reputation checks could not be completed.',
        },
        checks,
        verificationSummary: evaluation.verificationSummary,
        metadata: { cleanHost },
      };
    }

    return {
      id: crypto.randomUUID(),
      scanType: 'domain',
      sanitizedInput: cleanHost,
      timestamp: new Date().toISOString(),
      verdict: 'UNABLE TO VERIFY',
      riskLevel: 'unknown',
      riskScore: null,
      riskCategory: 'Unable to Verify',
      scoreBreakdown: {
        passedCount: 0,
        warningCount: 0,
        failedCount: 0,
        notCheckedCount: 1,
        coverageNote: 'Active public DNS records could not be resolved, so website inspection did not run.',
        formulaNote: 'No risk score calculated because no public server could be reached.',
        evidence: [],
      },
      verdictDescription: 'Domain inspection could not resolve active public DNS records.',
      explanation: {
        overallAssessment: `We could not resolve "${cleanHost}" to an active public server.`,
        mainFindings: [`Verification Check: ${message}`],
        whyProduced: 'Without active public DNS records, the website cannot be inspected externally.',
        recommendedAction: 'Double-check the domain spelling and confirm whether the site is currently online.',
        verificationLimitations: 'External reputation checks were skipped because no active public host could be verified.',
      },
      checks,
      verificationSummary: {
        completedChecks: 0,
        unavailableChecks: 1,
        confirmedThreats: 0,
      },
      metadata: { cleanHost },
    };
  }

  // 3. DNS Mail & Anti-Spoofing Records (MX, SPF, DMARC, NS)
  let mxRecordsCount = 0;
  let hasSpfRecord = false;
  let hasDmarcRecord = false;
  let nsCount = 0;

  if (process.env.NODE_ENV !== 'test' && process.env.VITEST !== 'true') {
    try {
      const [mx, txtRecords, dmarcRecords, ns] = await Promise.all([
        dns.resolveMx(cleanHost).catch(() => []),
        dns.resolveTxt(cleanHost).catch(() => []),
        dns.resolveTxt(`_dmarc.${cleanHost}`).catch(() => []),
        dns.resolveNs(cleanHost).catch(() => []),
      ]);

      mxRecordsCount = mx.length;
      nsCount = ns.length;

      const flatTxt = txtRecords.flat().join(' ').toLowerCase();
      hasSpfRecord = flatTxt.includes('v=spf1');
      const flatDmarc = dmarcRecords.flat().join(' ').toLowerCase();
      hasDmarcRecord = flatDmarc.includes('v=dmarc1');

      if (hasSpfRecord || hasDmarcRecord) {
        checks.push({
          id: 'dns_email_policies',
          title: 'Domain Email Protection Records (SPF / DMARC)',
          status: 'passed',
          evidenceType: 'verification',
          summary: `Active DNS records observed: ${[
            hasSpfRecord ? 'SPF policy' : null,
            hasDmarcRecord ? 'DMARC policy' : null,
            mxRecordsCount > 0 ? `${mxRecordsCount} mail server(s)` : null,
          ]
            .filter(Boolean)
            .join(', ')}.`,
        });
      } else {
        checks.push({
          id: 'dns_records_basic',
          title: 'DNS Configuration Checked',
          status: 'info',
          evidenceType: 'verification',
          summary: `${nsCount} nameserver(s) found. No public SPF or DMARC email anti-spoofing policy was published.`,
        });
      }
    } catch {
      // Non-fatal DNS enrichment
    }
  }

  // 4. Parallel Website Inspection: TLS Certificate, Redirect/HTTP Headers/Cookies, HTTP->HTTPS check, RDAP, Threat Intel
  const [certInfo, redirectSummary, httpRedirectsToHttps, rdap, providerResults] = await Promise.all([
    inspectTlsCertificate(cleanHost, resolvedIps[0]),
    inspectSafeRedirects(`https://${cleanHost}`),
    checkHttpToHttpsRedirect(cleanHost),
    queryRdap(cleanHost),
    checkDomainProviders(cleanHost, resolvedIps),
  ]);

  if (certInfo.valid) {
    checks.push({
      id: 'tls_valid',
      title: 'Valid HTTPS / TLS Certificate',
      status: 'passed',
      evidenceType: 'verification',
      summary: `Certificate issued by ${certInfo.issuer} (valid for ${certInfo.daysRemaining} days). Reminder: HTTPS encrypts traffic, but phishing sites also use valid certificates.`,
    });
  } else if (certInfo.error) {
    checks.push({
      id: 'tls_invalid',
      title: 'HTTPS / TLS Certificate Warning',
      status: 'warning',
      evidenceType: 'verification',
      summary: `${certInfo.error} Do not enter passwords on sites with broken or untrusted certificates.`,
      whyItMatters: 'An invalid or untrusted certificate prevents your browser from verifying the website owner.',
      recommendation: 'Avoid signing in until the site serves a trusted, unexpired TLS certificate.',
    });
  }

  if (redirectSummary.blockedReason) {
    checks.push({
      id: 'domain_redirect_blocked',
      title: 'Unsafe Redirect Behavior',
      status: 'failed',
      evidenceType: 'verification',
      summary: `The website attempted an unsafe redirect (${redirectSummary.blockedReason}).`,
    });
  } else if (redirectSummary.httpDowngrade) {
    checks.push({
      id: 'domain_redirect_downgrade',
      title: 'HTTPS-to-HTTP Downgrade Redirect',
      status: 'warning',
      evidenceType: 'heuristic',
      summary: 'The website redirects from encrypted HTTPS down to unencrypted HTTP.',
      whyItMatters: 'Downgrading from HTTPS strips encryption from subsequent page loads.',
    });
  } else if (redirectSummary.crossDomainRedirect) {
    checks.push({
      id: 'domain_cross_redirect',
      title: 'Cross-Domain Redirect Detected',
      status: 'warning',
      evidenceType: 'heuristic',
      summary: `Visiting "${cleanHost}" redirects visitors to a different domain ("${redirectSummary.finalHostname}").`,
    });
  }

  if (rdap.ageDays !== undefined) {
    if (rdap.ageDays < 30) {
      checks.push({
        id: 'new_domain',
        title: `Newly Registered Domain (${rdap.ageDays} days old)`,
        status: 'warning',
        evidenceType: 'heuristic',
        summary: `This domain was registered very recently (${rdap.registrationDate?.split('T')[0]}). Newly created domains are commonly used in short-lived phishing campaigns.`,
      });
    } else {
      const years = Math.floor(rdap.ageDays / 365);
      const ageLabel = years >= 1 ? `${years} year${years > 1 ? 's' : ''}` : `${rdap.ageDays} days`;
      checks.push({
        id: 'established_domain',
        title: `Established Domain Registration (${ageLabel})`,
        status: 'passed',
        evidenceType: 'verification',
        summary: `Domain was registered on ${rdap.registrationDate?.split('T')[0]}.`,
      });
    }
  }

  // Threat Intelligence Summary Check
  const malicious = providerResults.filter((p) => p.status === 'malicious');
  const suspicious = providerResults.filter((p) => p.status === 'suspicious');
  const clean = providerResults.filter((p) => p.status === 'clean');
  const unavailable = providerResults.filter(
    (p) => p.status === 'unavailable' || p.status === 'unconfigured' || p.status === 'error'
  );

  if (malicious.length > 0) {
    checks.push({
      id: 'domain_threat_match',
      title: 'Domain or Host Infrastructure Flagged',
      status: 'failed',
      evidenceType: 'threat_intel',
      summary: `Confirmed malicious activity or high-abuse hosting infrastructure reported across ${malicious.length} external security check${malicious.length > 1 ? 's' : ''}.`,
    });
  } else if (suspicious.length > 0) {
    checks.push({
      id: 'domain_threat_suspicious',
      title: 'Elevated Domain or Host IP Risk',
      status: 'warning',
      evidenceType: 'threat_intel',
      summary: `Concerning reputation or abuse reports were found for this domain or its hosting IP address.`,
    });
  } else if (clean.length > 0) {
    checks.push({
      id: 'domain_threat_clean',
      title: 'Domain & Host Reputation Checked',
      status: 'passed',
      evidenceType: 'threat_intel',
      summary: `Checked against ${clean.length} external domain, malware, and host IP reputation source${clean.length > 1 ? 's' : ''} with no malicious reports found.${
        unavailable.length > 0 ? ` (${unavailable.length} external source${unavailable.length > 1 ? 's were' : ' was'} temporarily unavailable.)` : ''
      }`,
    });
  } else {
    checks.push({
      id: 'domain_threat_unavailable',
      title: 'External Reputation Checks Unavailable',
      status: 'unavailable',
      evidenceType: 'verification',
      summary: 'External domain and host IP reputation services could not be reached during this check.',
    });
  }

  // 5. Website Security Analysis (HTTPS/TLS, 7 HTTP Headers, Cookies, Mixed Content, DNS & Threat Intel)
  const effectiveIsHttps = !redirectSummary.httpDowngrade && (certInfo.valid || Boolean(redirectSummary.tlsVerifiedOnFetch));
  const { analysis: websiteSecurity, additionalChecks } = buildWebsiteSecurityAnalysis({
    targetHost: cleanHost,
    inspectedUrl: redirectSummary.finalUrl || `https://${cleanHost}`,
    isHttps: effectiveIsHttps,
    certInfo,
    httpRedirectsToHttps,
    redirectSummary,
    dnsSignals: {
      resolvedIpCount: resolvedIps.length,
      primaryIp: resolvedIps[0],
      mxRecordsCount,
      nsCount,
      hasSpfRecord,
      hasDmarcRecord,
      domainAgeDays: rdap.ageDays,
      registrationDate: rdap.registrationDate,
      redirectCount: redirectSummary.redirectCount,
      crossDomainRedirect: redirectSummary.crossDomainRedirect,
      httpDowngrade: redirectSummary.httpDowngrade,
      finalDestinationHost:
        redirectSummary.finalHostname && redirectSummary.finalHostname !== cleanHost
          ? redirectSummary.finalHostname
          : undefined,
    },
    providers: providerResults,
  });

  checks.push(...additionalChecks);

  // 6. Weighted Risk Scoring & Evaluation
  const evaluation = evaluateRisk({
    providers: providerResults,
    checks,
    targetType: 'domain',
    targetIdentifier: cleanHost,
    requireExternalVerification: true,
    websiteSecurity,
  });

  const finalExplanation = await generateConsumerExplanation(
    'Website & Domain',
    cleanHost,
    evaluation.verdict,
    evaluation.riskLevel,
    checks,
    evaluation.explanation
  );

  return {
    id: crypto.randomUUID(),
    scanType: 'domain',
    sanitizedInput: cleanHost,
    timestamp: new Date().toISOString(),
    verdict: evaluation.verdict,
    riskLevel: evaluation.riskLevel,
    riskScore: evaluation.riskScore,
    riskCategory: evaluation.riskCategory,
    scoreBreakdown: evaluation.scoreBreakdown,
    verdictDescription: evaluation.verdictDescription,
    explanation: finalExplanation,
    checks,
    verificationSummary: evaluation.verificationSummary,
    websiteSecurity,
    metadata: {
      cleanHost,
      resolvedIpCount: resolvedIps.length,
      tlsValid: certInfo.valid,
      domainAgeDays: rdap.ageDays,
      mxRecordsCount,
      hasSpfRecord,
      hasDmarcRecord,
      redirectCount: redirectSummary.redirectCount,
    },
  };
}
