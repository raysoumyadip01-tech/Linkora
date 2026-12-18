import crypto from 'node:crypto';
import type { ScanResultPayload, SecurityCheckItem } from '../types/index.ts';
import {
  assertPublicHostname,
  checkHttpToHttpsRedirect,
  inspectSafeRedirects,
  normalizeAndValidateUrl,
  type SafeRedirectSummary,
} from '../security/validation.ts';
import { checkUrlProviders } from '../providers/index.ts';
import { evaluateRisk } from './riskEngine.ts';
import { generateConsumerExplanation } from './geminiExplainer.ts';
import { inspectTlsCertificate, type CertInfo } from './domainInspector.ts';
import { buildWebsiteSecurityAnalysis } from './websiteSecurityAnalyzer.ts';

const KNOWN_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
  'buff.ly', 'adf.ly', 'bit.do', 'cutt.ly', 'rb.gy', 'shorturl.at',
  'tiny.cc', 'bc.vc', 'qr.net', 'shorte.st',
]);

const TARGETED_BRANDS = [
  'paypal', 'apple', 'microsoft', 'google', 'netflix', 'amazon',
  'facebook', 'instagram', 'whatsapp', 'chase', 'wellsfargo', 'bankofamerica',
  'citibank', 'usps', 'fedex', 'dhl', 'ups', 'coinbase', 'binance', 'metamask',
  'dropbox', 'adobe', 'icloud', 'outlook', 'office365', 'steam',
];

const HOMOGLYPH_CHARS = /[а-яА-Я\u0400-\u04FF\u0370-\u03FF]/;

function summarizeThreatProviders(
  providers: Awaited<ReturnType<typeof checkUrlProviders>>,
  checks: SecurityCheckItem[]
) {
  const malicious = providers.filter((p) => p.status === 'malicious');
  const suspicious = providers.filter((p) => p.status === 'suspicious');
  const clean = providers.filter((p) => p.status === 'clean');
  const unavailable = providers.filter(
    (p) => p.status === 'unavailable' || p.status === 'unconfigured' || p.status === 'error'
  );

  if (malicious.length > 0) {
    checks.push({
      id: 'threat_intel_match',
      title: 'Confirmed Threat Database Match',
      status: 'failed',
      evidenceType: 'threat_intel',
      summary: `Confirmed malicious or phishing threat reported by ${malicious.length} active threat intelligence check${malicious.length > 1 ? 's' : ''}.`,
    });
  } else if (suspicious.length > 0) {
    checks.push({
      id: 'threat_intel_suspicious',
      title: 'Threat Reputation Warning',
      status: 'warning',
      evidenceType: 'threat_intel',
      summary: `Concerning reputation signals were detected by ${suspicious.length} external threat check${suspicious.length > 1 ? 's' : ''}.`,
    });
  } else if (clean.length > 0) {
    checks.push({
      id: 'threat_intel_clean',
      title: 'Threat Database Verification',
      status: 'passed',
      evidenceType: 'threat_intel',
      summary: `Checked against ${clean.length} active threat intelligence database${clean.length > 1 ? 's' : ''} with no malicious listings found.${
        unavailable.length > 0 ? ` (${unavailable.length} external source${unavailable.length > 1 ? 's were' : ' was'} temporarily unavailable.)` : ''
      }`,
    });
  } else {
    checks.push({
      id: 'threat_intel_unavailable',
      title: 'External Threat Databases Unavailable',
      status: 'unavailable',
      evidenceType: 'verification',
      summary: 'External threat databases could not be reached during this check, so live blacklist verification was not completed.',
    });
  }
}

export async function scanUrl(rawUrl: string): Promise<ScanResultPayload> {
  const norm = normalizeAndValidateUrl(rawUrl);

  if (!norm.valid) {
    const scanId = crypto.randomUUID();
    return {
      id: scanId,
      scanType: 'url',
      sanitizedInput: rawUrl.slice(0, 300),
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
        coverageNote: 'Only valid HTTP and HTTPS links can be checked.',
        formulaNote: 'No risk score calculated because the link format was invalid.',
        evidence: [],
      },
      verdictDescription: norm.error || 'The entered web address is invalid.',
      explanation: {
        overallAssessment: norm.error || 'The address you provided does not appear to be a valid website link.',
        mainFindings: ['Verification Check: The link format is invalid or uses an unsupported protocol.'],
        whyProduced: 'Only standard HTTP and HTTPS website links can be safely inspected.',
        recommendedAction: 'Check the spelling and format of the link and try again.',
        verificationLimitations: 'Because the link syntax was invalid, no external security checks could be run.',
      },
      checks: [
        {
          id: 'syntax_validation',
          title: 'URL Syntax Validation',
          status: 'failed',
          evidenceType: 'verification',
          summary: norm.error || 'Malformed link format.',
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

  // 1. IP Hostname Check
  if (norm.hasIpHostname) {
    checks.push({
      id: 'ip_hostname',
      title: 'Direct IP Address Hostname',
      status: 'warning',
      evidenceType: 'heuristic',
      summary: `The link points directly to an IP address (${norm.hostname}) rather than a registered domain name. Legitimate services rarely ask users to log in via raw IP addresses.`,
    });
  } else {
    checks.push({
      id: 'domain_format',
      title: 'Domain Format',
      status: 'passed',
      evidenceType: 'heuristic',
      summary: `Standard domain name structure (${norm.hostname}).`,
    });
  }

  // 2. Suspicious @ symbol check (HTTP Basic Auth deception trick)
  if (norm.hasSuspiciousAt) {
    checks.push({
      id: 'userinfo_trick',
      title: 'Deceptive @ Symbol Detected',
      status: 'failed',
      evidenceType: 'heuristic',
      summary: 'The link contains an "@" symbol. Attackers use this trick to show a trusted brand before the @ while actually sending you to a different server after the @.',
    });
  }

  // 3. Punycode & Homoglyph check
  if (norm.hasPunycode || HOMOGLYPH_CHARS.test(norm.hostname)) {
    checks.push({
      id: 'homoglyph_punycode',
      title: 'Lookalike International Domain (IDN)',
      status: 'warning',
      evidenceType: 'heuristic',
      summary: `The domain (${norm.hostname}) uses encoded or non-Latin lookalike characters that scammers sometimes use to mimic well-known brands.`,
    });
  }

  // 4. Unusual Port check
  if (norm.port && norm.port !== '80' && norm.port !== '443') {
    checks.push({
      id: 'custom_port',
      title: `Unusual Network Port (:${norm.port})`,
      status: 'warning',
      evidenceType: 'heuristic',
      summary: `The link connects over non-standard port ${norm.port} instead of standard web ports (80 or 443).`,
    });
  }

  // 5. Excessive Subdomain & Brand Impersonation check
  const subdomains = norm.hostname.split('.');
  if (subdomains.length > 4) {
    checks.push({
      id: 'excessive_subdomains',
      title: 'Excessive Subdomains',
      status: 'warning',
      evidenceType: 'heuristic',
      summary: `The web address nests ${subdomains.length} domain labels, a common technique to hide the true parent domain.`,
    });
  }

  if (subdomains.length >= 2) {
    const parentDomain = subdomains.slice(-2).join('.');
    const sld = subdomains[subdomains.length - 2];
    const thirdLevel = subdomains.length >= 3 ? subdomains[subdomains.length - 3] : '';
    const isMultiPartTld = ['co', 'com', 'org', 'net', 'gov', 'edu'].includes(sld);
    for (const brand of TARGETED_BRANDS) {
      const isAuthenticBrandDomain = sld === brand || (isMultiPartTld && thirdLevel === brand);
      if (norm.hostname.includes(brand) && !isAuthenticBrandDomain) {
        checks.push({
          id: 'brand_impersonation',
          title: `Potential Brand Impersonation (${brand.toUpperCase()})`,
          status: 'warning',
          evidenceType: 'heuristic',
          summary: `The address mentions "${brand}", which does not match the registered domain "${parentDomain}".`,
        });
        break;
      }
    }
  }

  // 6. URL Shortener check
  if (KNOWN_SHORTENERS.has(norm.hostname)) {
    checks.push({
      id: 'url_shortener',
      title: 'Shortened Link Detected',
      status: 'warning',
      evidenceType: 'heuristic',
      summary: `This link uses a URL shortener ("${norm.hostname}"), which hides the final destination address until opened.`,
    });
  }

  // 7. DNS Resolution & SSRF Prevention
  let resolvedIps: string[] = [];
  let ssrfBlocked = false;
  try {
    resolvedIps = await assertPublicHostname(norm.hostname);
    checks.push({
      id: 'dns_resolution',
      title: 'Public Host Verification',
      status: 'passed',
      evidenceType: 'verification',
      summary: 'Domain resolves to a valid public internet host.',
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'DNS lookup failed';
    if (message.includes('restricted') || message.includes('private') || message.includes('Local')) {
      ssrfBlocked = true;
      checks.push({
        id: 'ssrf_restriction',
        title: 'Restricted Private Network Target',
        status: 'failed',
        evidenceType: 'verification',
        summary: 'This address points to an internal, local, or private network range and cannot be safely accessed.',
      });
    } else {
      checks.push({
        id: 'dns_unresolved',
        title: 'Host Could Not Be Reached',
        status: 'warning',
        evidenceType: 'verification',
        summary: 'The domain does not currently resolve to an active public server.',
      });
    }
  }

  // 8. Safe Redirect + Header/Cookie/TLS Inspection (SSRF-validated per hop)
  let finalDestinationUrl = norm.normalizedUrl;
  let finalDestinationHost = norm.hostname;
  let redirectCount = 0;
  let redirectSummary: SafeRedirectSummary | undefined;
  let certInfo: CertInfo | undefined;
  let httpRedirectsToHttps: 'yes' | 'no' | 'not_checked' = 'not_checked';

  if (!ssrfBlocked && resolvedIps.length > 0) {
    redirectSummary = await inspectSafeRedirects(norm.normalizedUrl);
    redirectCount = redirectSummary.redirectCount;
    finalDestinationUrl = redirectSummary.finalUrl;
    finalDestinationHost = redirectSummary.finalHostname || norm.hostname;

    if (redirectSummary.blockedReason) {
      checks.push({
        id: 'redirect_blocked',
        title: 'Unsafe Redirect Blocked',
        status: 'failed',
        evidenceType: 'verification',
        summary: `The link attempted to redirect to an unsafe or restricted destination (${redirectSummary.blockedReason}).`,
      });
    } else {
      if (redirectSummary.httpDowngrade) {
        checks.push({
          id: 'redirect_http_downgrade',
          title: 'Insecure Redirect Downgrade',
          status: 'warning',
          evidenceType: 'heuristic',
          summary: 'This link starts on HTTPS but redirects to an unencrypted HTTP destination.',
        });
      } else if (redirectSummary.crossDomainRedirect) {
        const sanitizedFinal = normalizeAndValidateUrl(redirectSummary.finalUrl).sanitizedUrl || finalDestinationHost;
        checks.push({
          id: 'cross_domain_redirect',
          title: 'Cross-Domain Redirect Detected',
          status: 'warning',
          evidenceType: 'heuristic',
          summary: `This link redirects away from "${norm.hostname}" to a different destination (${sanitizedFinal}).`,
        });
      } else if (redirectCount > 0) {
        checks.push({
          id: 'redirect_same_domain',
          title: 'Redirect Behavior Checked',
          status: 'passed',
          evidenceType: 'verification',
          summary: `Followed ${redirectCount} safe redirect${redirectCount > 1 ? 's' : ''} within the same domain.`,
        });
      }

      // Inspect TLS cert on destination host when final destination is HTTPS
      let finalIsHttps = false;
      try {
        finalIsHttps = new URL(finalDestinationUrl).protocol === 'https:';
      } catch {
        finalIsHttps = norm.protocol === 'https:';
      }

      if (finalIsHttps && (!norm.port || norm.port === '443')) {
        try {
          const destIps =
            finalDestinationHost === norm.hostname ? resolvedIps : await assertPublicHostname(finalDestinationHost);
          const [tlsRes, httpUpRes] = await Promise.all([
            inspectTlsCertificate(finalDestinationHost, destIps[0]),
            norm.hasIpHostname ? Promise.resolve<'not_checked'>('not_checked') : checkHttpToHttpsRedirect(finalDestinationHost),
          ]);
          certInfo = tlsRes;
          httpRedirectsToHttps = httpUpRes;

          if (!certInfo.valid && certInfo.error) {
            checks.push({
              id: 'tls_invalid',
              title: 'HTTPS / TLS Certificate Warning',
              status: 'warning',
              evidenceType: 'verification',
              summary: `${certInfo.error} Do not enter passwords on sites with broken or untrusted certificates.`,
            });
          } else if (certInfo.valid) {
            checks.push({
              id: 'tls_valid',
              title: 'Valid HTTPS / TLS Certificate',
              status: 'passed',
              evidenceType: 'verification',
              summary: `Certificate issued by ${certInfo.issuer} (valid for ${certInfo.daysRemaining} days).`,
            });
          }
        } catch {
          // Non-fatal if destination TLS probe fails after redirect
        }
      }
    }
  }

  // 9. Query Threat Intelligence Providers (URL + Final Destination if redirected)
  let providerResults = ssrfBlocked ? [] : await checkUrlProviders(norm.normalizedUrl, norm.hostname);
  if (!ssrfBlocked && finalDestinationUrl !== norm.normalizedUrl && !redirectSummary?.blockedReason) {
    const destResults = await checkUrlProviders(finalDestinationUrl, finalDestinationHost);
    providerResults = [...providerResults, ...destResults];
  }

  if (!ssrfBlocked) {
    summarizeThreatProviders(providerResults, checks);
  }

  // 10. Build Website Security Analysis (Headers, Cookies, TLS, Mixed Content) when public host was inspected
  let websiteSecurity;
  if (!ssrfBlocked && resolvedIps.length > 0 && !redirectSummary?.blockedReason) {
    let finalProtocolIsHttps = norm.protocol === 'https:';
    try {
      finalProtocolIsHttps = new URL(finalDestinationUrl).protocol === 'https:';
    } catch {
      // keep initial
    }

    const built = buildWebsiteSecurityAnalysis({
      targetHost: finalDestinationHost,
      inspectedUrl: normalizeAndValidateUrl(finalDestinationUrl).sanitizedUrl || norm.sanitizedUrl,
      isHttps: finalProtocolIsHttps,
      certInfo,
      httpRedirectsToHttps,
      redirectSummary,
      dnsSignals: {
        resolvedIpCount: resolvedIps.length,
        primaryIp: resolvedIps[0],
        mxRecordsCount: 0,
        nsCount: 0,
        hasSpfRecord: false,
        hasDmarcRecord: false,
        redirectCount,
        crossDomainRedirect: Boolean(redirectSummary?.crossDomainRedirect),
        httpDowngrade: Boolean(redirectSummary?.httpDowngrade),
        finalDestinationHost: finalDestinationHost !== norm.hostname ? finalDestinationHost : undefined,
      },
      providers: providerResults,
    });
    websiteSecurity = built.analysis;
    checks.push(...built.additionalChecks);
  }

  // 11. Unified Weighted Risk Evaluation
  const evaluation = evaluateRisk({
    providers: providerResults,
    checks,
    targetType: 'url',
    targetIdentifier: norm.hostname,
    requireExternalVerification: !ssrfBlocked,
    websiteSecurity,
  });

  // 12. Consumer-Friendly Explanation
  const finalExplanation = await generateConsumerExplanation(
    'URL',
    norm.sanitizedUrl,
    evaluation.verdict,
    evaluation.riskLevel,
    checks,
    evaluation.explanation
  );

  return {
    id: crypto.randomUUID(),
    scanType: 'url',
    sanitizedInput: norm.sanitizedUrl,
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
      hostname: norm.hostname,
      protocol: norm.protocol,
      port: norm.port || (norm.protocol === 'https:' ? '443' : '80'),
      redirectCount,
      finalDestinationHost: finalDestinationHost !== norm.hostname ? finalDestinationHost : undefined,
      subdomainCount: subdomains.length,
    },
  };
}
