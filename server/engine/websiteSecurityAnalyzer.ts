import type {
  CookieSecurityAnalysis,
  CookieSecurityItem,
  DnsDomainSignals,
  HttpHeaderAnalysis,
  MixedContentAnalysis,
  ProviderFinding,
  SecurityCheckItem,
  ThreatIntelDisplayItem,
  TlsHttpsAnalysis,
  WebsiteSecurityAnalysis,
} from '../types/index.ts';
import type { CertInfo } from './domainInspector.ts';
import type { SafeRedirectSummary } from '../security/validation.ts';

function getSingleHeader(headers: Record<string, string | string[]>, name: string): string | undefined {
  const val = headers[name.toLowerCase()];
  if (Array.isArray(val)) return val.join(', ');
  return typeof val === 'string' ? val : undefined;
}

function truncateObserved(val: string, maxLen = 140): string {
  return val.length > maxLen ? `${val.slice(0, maxLen)}…` : val;
}

const SAFE_REFERRER_POLICIES = new Set([
  'no-referrer',
  'same-origin',
  'strict-origin',
  'strict-origin-when-cross-origin',
  'no-referrer-when-downgrade',
  'origin-when-cross-origin',
]);

// Analyze the 7 core HTTP security headers without trusting mere presence.
export function analyzeHttpHeaders(
  rawHeaders: Record<string, string | string[]> | undefined,
  options: { isHttps: boolean }
): HttpHeaderAnalysis[] {
  if (!rawHeaders) {
    return [
      {
        headerName: 'Strict-Transport-Security',
        displayName: 'Strict-Transport-Security (HSTS)',
        status: 'not_checked',
        checkStatus: 'unavailable',
        purpose: 'Tells browsers to always connect using encrypted HTTPS instead of plain HTTP.',
        whyItMatters: 'Without HSTS, visitors on untrusted Wi-Fi can be intercepted during an initial unencrypted HTTP request.',
        recommendation: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses.',
      },
      {
        headerName: 'Content-Security-Policy',
        displayName: 'Content-Security-Policy (CSP)',
        status: 'not_checked',
        checkStatus: 'unavailable',
        purpose: 'Controls which scripts, styles, frames, and external resources the browser is allowed to load.',
        whyItMatters: 'Helps block malicious injected scripts (XSS) and unauthorized third-party code.',
        recommendation: "Define a strict Content-Security-Policy starting with default-src 'self'.",
      },
      {
        headerName: 'X-Frame-Options',
        displayName: 'X-Frame-Options',
        status: 'not_checked',
        checkStatus: 'unavailable',
        purpose: 'Controls whether other websites can embed this page inside an iframe.',
        whyItMatters: 'Protects visitors against clickjacking attacks where hidden frames trick users into clicking.',
        recommendation: 'Set X-Frame-Options: SAMEORIGIN (or DENY) and CSP frame-ancestors.',
      },
      {
        headerName: 'X-Content-Type-Options',
        displayName: 'X-Content-Type-Options',
        status: 'not_checked',
        checkStatus: 'unavailable',
        purpose: 'Prevents browsers from guessing file types (MIME sniffing) away from the declared type.',
        whyItMatters: 'Stops uploaded or disguised files from accidentally executing as scripts.',
        recommendation: 'Set X-Content-Type-Options: nosniff.',
      },
      {
        headerName: 'Referrer-Policy',
        displayName: 'Referrer-Policy',
        status: 'not_checked',
        checkStatus: 'unavailable',
        purpose: 'Controls how much page address information is shared when following outbound links.',
        whyItMatters: 'Prevents private URL paths or query parameters from leaking to third-party sites.',
        recommendation: 'Set Referrer-Policy: strict-origin-when-cross-origin.',
      },
      {
        headerName: 'Permissions-Policy',
        displayName: 'Permissions-Policy',
        status: 'not_checked',
        checkStatus: 'unavailable',
        purpose: 'Restricts browser access to sensitive device capabilities like camera, microphone, and location.',
        whyItMatters: 'Reduces the risk of embedded scripts silently requesting sensitive hardware permissions.',
        recommendation: 'Set Permissions-Policy to disable unused APIs, e.g., camera=(), microphone=(), geolocation=().',
      },
      {
        headerName: 'Cross-Origin-Opener-Policy',
        displayName: 'Cross-Origin-Opener-Policy (COOP)',
        status: 'not_checked',
        checkStatus: 'unavailable',
        purpose: 'Isolates the top-level browser window from unrelated popups or opened tabs.',
        whyItMatters: 'Helps prevent cross-origin window interference and speculative side-channel attacks.',
        recommendation: 'Set Cross-Origin-Opener-Policy: same-origin where cross-origin popups are not needed.',
      },
    ];
  }

  const results: HttpHeaderAnalysis[] = [];

  // 1. Strict-Transport-Security (HSTS)
  const hsts = getSingleHeader(rawHeaders, 'strict-transport-security')?.trim();
  if (!hsts) {
    results.push({
      headerName: 'Strict-Transport-Security',
      displayName: 'Strict-Transport-Security (HSTS)',
      status: 'missing',
      checkStatus: 'warning',
      purpose: 'Tells browsers to always connect using encrypted HTTPS instead of plain HTTP.',
      whyItMatters: 'Without HSTS, attackers on local networks may downgrade an initial connection before HTTPS loads.',
      recommendation: 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS.',
    });
  } else {
    const maxAgeMatch = hsts.match(/max-age\s*=\s*(\d+)/i);
    const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : -1;
    if (!options.isHttps) {
      results.push({
        headerName: 'Strict-Transport-Security',
        displayName: 'Strict-Transport-Security (HSTS)',
        status: 'misconfigured',
        checkStatus: 'warning',
        observedValue: truncateObserved(hsts),
        purpose: 'Tells browsers to always connect using encrypted HTTPS instead of plain HTTP.',
        whyItMatters: 'Browsers ignore HSTS headers delivered over unencrypted HTTP.',
        issueDetail: 'HSTS was sent over plain HTTP where browsers ignore it.',
        recommendation: 'Serve the site over HTTPS and send Strict-Transport-Security on HTTPS responses.',
      });
    } else if (maxAge < 86400) {
      results.push({
        headerName: 'Strict-Transport-Security',
        displayName: 'Strict-Transport-Security (HSTS)',
        status: 'misconfigured',
        checkStatus: 'warning',
        observedValue: truncateObserved(hsts),
        purpose: 'Tells browsers to always connect using encrypted HTTPS instead of plain HTTP.',
        whyItMatters: 'A max-age of 0 disables HSTS, and a very short max-age leaves return visitors unprotected.',
        issueDetail: maxAge === 0 ? 'max-age=0 disables HSTS protection.' : 'HSTS max-age is missing or shorter than 1 day.',
        recommendation: 'Increase max-age to at least 31536000 (1 year) and consider includeSubDomains.',
      });
    } else {
      results.push({
        headerName: 'Strict-Transport-Security',
        displayName: 'Strict-Transport-Security (HSTS)',
        status: 'detected',
        checkStatus: 'passed',
        observedValue: truncateObserved(hsts),
        purpose: 'Tells browsers to always connect using encrypted HTTPS instead of plain HTTP.',
        whyItMatters: 'Enforces encrypted connections and defends against HTTPS downgrade tricks.',
      });
    }
  }

  // 2. Content-Security-Policy (CSP)
  const csp = getSingleHeader(rawHeaders, 'content-security-policy')?.trim();
  if (!csp) {
    results.push({
      headerName: 'Content-Security-Policy',
      displayName: 'Content-Security-Policy (CSP)',
      status: 'missing',
      checkStatus: 'warning',
      purpose: 'Controls which scripts, styles, frames, and external resources the browser is allowed to load.',
      whyItMatters: 'Without a CSP, malicious injected scripts can execute more easily if a site bug exists.',
      recommendation: "Add a Content-Security-Policy header restricting scripts (e.g., default-src 'self'; script-src 'self').",
    });
  } else {
    const cspLower = csp.toLowerCase();
    const weakIssues: string[] = [];
    if (!cspLower.includes('default-src') && !cspLower.includes('script-src')) {
      weakIssues.push('lacks default-src or script-src restrictions');
    }
    if (cspLower.includes("'unsafe-inline'") && (cspLower.includes('script-src') || cspLower.includes('default-src'))) {
      weakIssues.push("allows 'unsafe-inline' scripts");
    }
    if (cspLower.includes("'unsafe-eval'")) {
      weakIssues.push("allows 'unsafe-eval'");
    }
    if (/(?:default-src|script-src)[^;]*\s\*(?:\s|;|$)/.test(cspLower)) {
      weakIssues.push('uses a wildcard (*) source');
    }

    if (weakIssues.length > 0) {
      results.push({
        headerName: 'Content-Security-Policy',
        displayName: 'Content-Security-Policy (CSP)',
        status: 'misconfigured',
        checkStatus: 'warning',
        observedValue: truncateObserved(csp),
        purpose: 'Controls which scripts, styles, frames, and external resources the browser is allowed to load.',
        whyItMatters: 'Permissive script rules significantly weaken protection against cross-site scripting (XSS).',
        issueDetail: `Policy ${weakIssues.join(', ')}.`,
        recommendation: "Remove 'unsafe-inline', 'unsafe-eval', and wildcard script sources; use nonces or strict allowlists.",
      });
    } else {
      results.push({
        headerName: 'Content-Security-Policy',
        displayName: 'Content-Security-Policy (CSP)',
        status: 'detected',
        checkStatus: 'passed',
        observedValue: truncateObserved(csp),
        purpose: 'Controls which scripts, styles, frames, and external resources the browser is allowed to load.',
        whyItMatters: 'Reduces the risk of injected scripts or unauthorized external resources executing.',
      });
    }
  }

  // 3. X-Frame-Options (also inspect CSP frame-ancestors context)
  const xfo = getSingleHeader(rawHeaders, 'x-frame-options')?.trim();
  const hasCspFrameAncestors = Boolean(csp && /frame-ancestors\s+[^;]+/i.test(csp));
  if (!xfo) {
    if (hasCspFrameAncestors) {
      results.push({
        headerName: 'X-Frame-Options',
        displayName: 'X-Frame-Options',
        status: 'detected',
        checkStatus: 'passed',
        observedValue: 'Covered via CSP frame-ancestors',
        purpose: 'Controls whether other websites can embed this page inside an iframe.',
        whyItMatters: 'Prevents clickjacking attacks where attackers disguise clickable buttons inside invisible frames.',
      });
    } else {
      results.push({
        headerName: 'X-Frame-Options',
        displayName: 'X-Frame-Options',
        status: 'missing',
        checkStatus: 'warning',
        purpose: 'Controls whether other websites can embed this page inside an iframe.',
        whyItMatters: 'Missing framing restrictions can allow malicious sites to embed pages for clickjacking.',
        recommendation: 'Set X-Frame-Options: SAMEORIGIN (or DENY) and define frame-ancestors in CSP.',
      });
    }
  } else {
    const xfoUpper = xfo.toUpperCase();
    if (xfoUpper === 'DENY' || xfoUpper === 'SAMEORIGIN') {
      results.push({
        headerName: 'X-Frame-Options',
        displayName: 'X-Frame-Options',
        status: 'detected',
        checkStatus: 'passed',
        observedValue: xfo,
        purpose: 'Controls whether other websites can embed this page inside an iframe.',
        whyItMatters: 'Protects users from deceptive clickjacking overlays.',
      });
    } else {
      results.push({
        headerName: 'X-Frame-Options',
        displayName: 'X-Frame-Options',
        status: 'misconfigured',
        checkStatus: 'warning',
        observedValue: truncateObserved(xfo),
        purpose: 'Controls whether other websites can embed this page inside an iframe.',
        whyItMatters: 'Deprecated or invalid directives like ALLOW-FROM are ignored by modern browsers.',
        issueDetail: `Unrecognized or deprecated value "${truncateObserved(xfo, 60)}".`,
        recommendation: 'Replace with X-Frame-Options: SAMEORIGIN or DENY and CSP frame-ancestors.',
      });
    }
  }

  // 4. X-Content-Type-Options
  const xcto = getSingleHeader(rawHeaders, 'x-content-type-options')?.trim();
  if (!xcto) {
    results.push({
      headerName: 'X-Content-Type-Options',
      displayName: 'X-Content-Type-Options',
      status: 'missing',
      checkStatus: 'warning',
      purpose: 'Prevents browsers from guessing file types (MIME sniffing) away from the declared Content-Type.',
      whyItMatters: 'Stops plain or uploaded files from being interpreted as executable JavaScript.',
      recommendation: 'Add X-Content-Type-Options: nosniff to all server responses.',
    });
  } else if (xcto.toLowerCase() !== 'nosniff') {
    results.push({
      headerName: 'X-Content-Type-Options',
      displayName: 'X-Content-Type-Options',
      status: 'misconfigured',
      checkStatus: 'warning',
      observedValue: truncateObserved(xcto),
      purpose: 'Prevents browsers from guessing file types (MIME sniffing) away from the declared Content-Type.',
      whyItMatters: 'Only the exact value "nosniff" disables browser MIME sniffing.',
      issueDetail: `Expected "nosniff", received "${truncateObserved(xcto, 50)}".`,
      recommendation: 'Change X-Content-Type-Options to exactly nosniff.',
    });
  } else {
    results.push({
      headerName: 'X-Content-Type-Options',
      displayName: 'X-Content-Type-Options',
      status: 'detected',
      checkStatus: 'passed',
      observedValue: xcto,
      purpose: 'Prevents browsers from guessing file types (MIME sniffing) away from the declared Content-Type.',
      whyItMatters: 'Ensures browsers respect declared file types and avoid accidental script execution.',
    });
  }

  // 5. Referrer-Policy
  const referrer = getSingleHeader(rawHeaders, 'referrer-policy')?.trim();
  if (!referrer) {
    results.push({
      headerName: 'Referrer-Policy',
      displayName: 'Referrer-Policy',
      status: 'missing',
      checkStatus: 'warning',
      purpose: 'Controls how much URL path information is shared when a visitor clicks an external link.',
      whyItMatters: 'Helps prevent sensitive URL paths or tokens from leaking in cross-site Referer headers.',
      recommendation: 'Set Referrer-Policy: strict-origin-when-cross-origin (or no-referrer).',
    });
  } else {
    const tokens = referrer
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    const effective = tokens[tokens.length - 1] || '';
    if (effective === 'unsafe-url' || !SAFE_REFERRER_POLICIES.has(effective)) {
      results.push({
        headerName: 'Referrer-Policy',
        displayName: 'Referrer-Policy',
        status: 'misconfigured',
        checkStatus: 'warning',
        observedValue: truncateObserved(referrer),
        purpose: 'Controls how much URL path information is shared when a visitor clicks an external link.',
        whyItMatters: 'Using unsafe-url or an unrecognized value can expose full query strings to external sites.',
        issueDetail:
          effective === 'unsafe-url'
            ? 'unsafe-url exposes full paths and query parameters on every outbound request.'
            : `Unrecognized or weak referrer policy "${effective}".`,
        recommendation: 'Use Referrer-Policy: strict-origin-when-cross-origin or same-origin.',
      });
    } else {
      results.push({
        headerName: 'Referrer-Policy',
        displayName: 'Referrer-Policy',
        status: 'detected',
        checkStatus: 'passed',
        observedValue: truncateObserved(referrer),
        purpose: 'Controls how much URL path information is shared when a visitor clicks an external link.',
        whyItMatters: 'Limits third-party leakage of full page URLs and query strings.',
      });
    }
  }

  // 6. Permissions-Policy
  const permissions = getSingleHeader(rawHeaders, 'permissions-policy')?.trim();
  if (!permissions) {
    results.push({
      headerName: 'Permissions-Policy',
      displayName: 'Permissions-Policy',
      status: 'missing',
      checkStatus: 'warning',
      purpose: 'Restricts browser access to sensitive device capabilities like camera, microphone, and geolocation.',
      whyItMatters: 'Prevents embedded third-party content from requesting device hardware access unexpectedly.',
      recommendation: 'Set Permissions-Policy: camera=(), microphone=(), geolocation=().',
    });
  } else {
    const permLower = permissions.toLowerCase();
    if (/(?:camera|microphone|geolocation)\s*=\s*\*/.test(permLower)) {
      results.push({
        headerName: 'Permissions-Policy',
        displayName: 'Permissions-Policy',
        status: 'misconfigured',
        checkStatus: 'warning',
        observedValue: truncateObserved(permissions),
        purpose: 'Restricts browser access to sensitive device capabilities like camera, microphone, and geolocation.',
        whyItMatters: 'Wildcard (*) permissions allow any embedded frame to access sensitive sensors.',
        issueDetail: 'Allows wildcard (*) access to sensitive browser hardware capabilities.',
        recommendation: 'Restrict camera, microphone, and geolocation to () or (self) only.',
      });
    } else {
      results.push({
        headerName: 'Permissions-Policy',
        displayName: 'Permissions-Policy',
        status: 'detected',
        checkStatus: 'passed',
        observedValue: truncateObserved(permissions),
        purpose: 'Restricts browser access to sensitive device capabilities like camera, microphone, and geolocation.',
        whyItMatters: 'Explicitly controls which features pages and embedded frames may request.',
      });
    }
  }

  // 7. Cross-Origin-Opener-Policy
  const coop = getSingleHeader(rawHeaders, 'cross-origin-opener-policy')?.trim();
  if (!coop) {
    results.push({
      headerName: 'Cross-Origin-Opener-Policy',
      displayName: 'Cross-Origin-Opener-Policy (COOP)',
      status: 'missing',
      checkStatus: 'warning',
      purpose: 'Isolates the top-level browser browsing context from unrelated cross-origin windows.',
      whyItMatters: 'Protects against window-opener manipulation and cross-origin timing attacks.',
      recommendation: 'Set Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups if OAuth popups are used).',
    });
  } else {
    const coopLower = coop.toLowerCase();
    if (coopLower === 'same-origin' || coopLower === 'same-origin-allow-popups') {
      results.push({
        headerName: 'Cross-Origin-Opener-Policy',
        displayName: 'Cross-Origin-Opener-Policy (COOP)',
        status: 'detected',
        checkStatus: 'passed',
        observedValue: coop,
        purpose: 'Isolates the top-level browser browsing context from unrelated cross-origin windows.',
        whyItMatters: 'Prevents untrusted external pages opened in new tabs from retaining window access.',
      });
    } else {
      results.push({
        headerName: 'Cross-Origin-Opener-Policy',
        displayName: 'Cross-Origin-Opener-Policy (COOP)',
        status: 'misconfigured',
        checkStatus: 'warning',
        observedValue: truncateObserved(coop),
        purpose: 'Isolates the top-level browser browsing context from unrelated cross-origin windows.',
        whyItMatters: 'unsafe-none does not isolate the browsing context from cross-origin windows.',
        issueDetail: `Policy "${truncateObserved(coop, 40)}" does not enforce cross-origin window isolation.`,
        recommendation: 'Set Cross-Origin-Opener-Policy: same-origin or same-origin-allow-popups.',
      });
    }
  }

  return results;
}

// Parse and evaluate ONLY observable Set-Cookie HTTP response headers
export function analyzeSetCookieHeaders(
  setCookieHeaders: string[] | undefined,
  options: { inspected: boolean; isHttps: boolean }
): CookieSecurityAnalysis {
  const scopeNote =
    'Only Set-Cookie headers returned directly in the inspected public HTTP response were examined. Browser cookies set dynamically by JavaScript or after signing in are not inspected.';

  if (!options.inspected) {
    return {
      inspected: false,
      cookieCount: 0,
      cookies: [],
      scopeNote,
    };
  }

  const rawCookies = setCookieHeaders || [];
  const cookies: CookieSecurityItem[] = rawCookies.slice(0, 15).map((raw) => {
    const segments = raw.split(';').map((s) => s.trim());
    const namePair = segments[0] || '';
    const eqIdx = namePair.indexOf('=');
    const cookieName = (eqIdx > 0 ? namePair.slice(0, eqIdx) : namePair || 'cookie').trim().slice(0, 64);

    let secure = false;
    let httpOnly = false;
    let sameSite: CookieSecurityItem['sameSite'] = 'Missing';
    let domain: string | undefined;
    let path: string | undefined;

    for (const attr of segments.slice(1)) {
      const lower = attr.toLowerCase();
      if (lower === 'secure') {
        secure = true;
      } else if (lower === 'httponly') {
        httpOnly = true;
      } else if (lower.startsWith('samesite=')) {
        const val = lower.slice(9).trim();
        if (val === 'strict') sameSite = 'Strict';
        else if (val === 'lax') sameSite = 'Lax';
        else if (val === 'none') sameSite = 'None';
        else sameSite = 'Invalid';
      } else if (lower.startsWith('domain=')) {
        domain = attr.slice(7).trim().slice(0, 120);
      } else if (lower.startsWith('path=')) {
        path = attr.slice(5).trim().slice(0, 120);
      }
    }

    const missingAttributes: string[] = [];
    const issues: string[] = [];

    if (!secure) {
      missingAttributes.push('Secure');
      issues.push(
        options.isHttps
          ? 'Missing Secure flag: cookie could be sent over an accidental plain HTTP request.'
          : 'Missing Secure flag over unencrypted HTTP.'
      );
    }
    if (!httpOnly) {
      missingAttributes.push('HttpOnly');
      issues.push('Missing HttpOnly flag: client-side JavaScript could read this cookie if XSS occurs.');
    }
    if (sameSite === 'Missing') {
      missingAttributes.push('SameSite');
      issues.push('Missing SameSite attribute: explicit Lax or Strict protection against CSRF is not declared.');
    } else if (sameSite === 'Invalid') {
      issues.push('Unrecognized SameSite attribute value.');
    } else if (sameSite === 'None' && !secure) {
      issues.push('SameSite=None requires the Secure attribute; browsers reject SameSite=None without Secure.');
    }

    const status =
      (sameSite === 'None' && !secure) || (!secure && options.isHttps && !httpOnly)
        ? 'warning'
        : issues.length > 0
        ? 'warning'
        : 'passed';

    return {
      name: cookieName,
      secure,
      httpOnly,
      sameSite,
      domain,
      path,
      status,
      missingAttributes,
      issues,
    };
  });

  return {
    inspected: true,
    cookieCount: cookies.length,
    cookies,
    scopeNote,
  };
}

// Passively inspect bounded HTML snippet for http:// references when site is served over HTTPS
export function detectMixedContent(htmlSnippet: string | undefined, isHttps: boolean): MixedContentAnalysis {
  if (!isHttps) {
    return {
      checked: false,
      status: 'unavailable',
      activeCount: 0,
      passiveCount: 0,
      examples: [],
      summary: 'Mixed-content checks apply when the page loads over HTTPS.',
    };
  }

  if (!htmlSnippet) {
    return {
      checked: false,
      status: 'unavailable',
      activeCount: 0,
      passiveCount: 0,
      examples: [],
      summary: 'No HTML document body was available for passive mixed-content inspection.',
    };
  }

  const examples: string[] = [];
  let activeCount = 0;
  let passiveCount = 0;

  // Match active tags (script, iframe, object, embed, form) loading http://
  const activeTagRegex = /<(?:script|iframe|embed|object|form)\b[^>]*(?:src|action|data)\s*=\s*["'](http:\/\/[^"'\s>]+)["'][^>]*>/gi;
  let m: RegExpExecArray | null;
  while ((m = activeTagRegex.exec(htmlSnippet)) !== null) {
    activeCount++;
    if (examples.length < 4) examples.push(`Active resource over HTTP: ${m[1].slice(0, 90)}`);
  }

  // Match passive tags (img, link, video, audio, source) loading http:// (excluding standard xmlns/a href links)
  const passiveTagRegex = /<(?:img|link|video|audio|source)\b[^>]*(?:src|href)\s*=\s*["'](http:\/\/[^"'\s>]+)["'][^>]*>/gi;
  while ((m = passiveTagRegex.exec(htmlSnippet)) !== null) {
    passiveCount++;
    if (examples.length < 4) examples.push(`Media/stylesheet over HTTP: ${m[1].slice(0, 90)}`);
  }

  if (activeCount > 0) {
    return {
      checked: true,
      status: 'warning',
      activeCount,
      passiveCount,
      examples,
      summary: `Detected ${activeCount} active HTTP resource reference(s) inside an HTTPS page, which browsers often block or flag as mixed content.`,
    };
  }

  if (passiveCount > 0) {
    return {
      checked: true,
      status: 'warning',
      activeCount,
      passiveCount,
      examples,
      summary: `Detected ${passiveCount} passive HTTP image/stylesheet reference(s) inside an HTTPS page.`,
    };
  }

  return {
    checked: true,
    status: 'passed',
    activeCount: 0,
    passiveCount: 0,
    examples: [],
    summary: 'No unencrypted http:// resource loads were observed in the inspected HTML markup.',
  };
}

export function buildThreatIntelDisplay(providers: ProviderFinding[]): ThreatIntelDisplayItem[] {
  return providers.map((p) => {
    if (p.status === 'malicious') {
      return {
        name: p.name,
        status: 'malicious',
        summary: p.threatType ? `Flagged (${p.threatType})` : 'Confirmed malicious report found.',
      };
    }
    if (p.status === 'suspicious') {
      return {
        name: p.name,
        status: 'suspicious',
        summary: p.details || 'Concerning reputation signals reported.',
      };
    }
    if (p.status === 'clean') {
      return {
        name: p.name,
        status: 'clean',
        summary: 'No malicious listings reported.',
      };
    }
    return {
      name: p.name,
      status: 'not_checked',
      summary: 'Source could not be checked during this scan.',
    };
  });
}

export function buildWebsiteSecurityAnalysis(params: {
  targetHost: string;
  inspectedUrl: string;
  isHttps: boolean;
  certInfo?: CertInfo;
  httpRedirectsToHttps: 'yes' | 'no' | 'not_checked';
  redirectSummary?: SafeRedirectSummary;
  dnsSignals: DnsDomainSignals;
  providers: ProviderFinding[];
}): {
  analysis: WebsiteSecurityAnalysis;
  additionalChecks: SecurityCheckItem[];
} {
  const { targetHost, inspectedUrl, isHttps, certInfo, httpRedirectsToHttps, redirectSummary, dnsSignals, providers } = params;
  const additionalChecks: SecurityCheckItem[] = [];

  const httpResponseObserved = Boolean(redirectSummary?.finalHeaders);
  const connectionSecure = isHttps && Boolean(certInfo ? certInfo.valid : redirectSummary?.tlsVerifiedOnFetch);
  const tlsValid = isHttps && Boolean(certInfo ? certInfo.valid : redirectSummary?.tlsVerifiedOnFetch);

  let tlsStatus: TlsHttpsAnalysis['status'] = 'passed';
  let tlsSummary = 'Secure HTTPS connection and valid TLS certificate observed.';

  if (!isHttps) {
    tlsStatus = 'warning';
    tlsSummary = 'The target used unencrypted HTTP rather than HTTPS.';
    additionalChecks.push({
      id: 'no_https',
      title: 'Unencrypted HTTP Connection',
      status: 'warning',
      evidenceType: 'configuration',
      summary: 'This link uses plain HTTP without TLS encryption.',
      whyItMatters: 'Traffic over plain HTTP can be viewed or altered on shared networks.',
      recommendation: 'Use HTTPS whenever visiting or hosting a website.',
    });
  } else if (certInfo && !certInfo.valid) {
    tlsStatus = 'warning';
    tlsSummary = certInfo.error || 'TLS certificate validation warning.';
  } else if (certInfo && certInfo.valid && certInfo.daysRemaining !== undefined && certInfo.daysRemaining <= 14) {
    tlsStatus = 'warning';
    tlsSummary = `TLS certificate is valid now, but expires in ${certInfo.daysRemaining} day(s).`;
    additionalChecks.push({
      id: 'tls_expiring_soon',
      title: `TLS Certificate Expiring Soon (${certInfo.daysRemaining} days)`,
      status: 'warning',
      evidenceType: 'configuration',
      summary: `Certificate issued by ${certInfo.issuer || 'CA'} expires within 14 days.`,
      whyItMatters: 'An expired certificate triggers browser security warnings and interrupts trusted connections.',
      recommendation: 'Renew the TLS certificate and enable automatic renewal.',
    });
  } else if (!certInfo && !redirectSummary?.tlsVerifiedOnFetch) {
    tlsStatus = 'unavailable';
    tlsSummary = 'Live HTTPS handshake could not be completed during this check.';
  }

  if (httpRedirectsToHttps === 'no') {
    additionalChecks.push({
      id: 'http_no_https_redirect',
      title: 'Plain HTTP Does Not Redirect to HTTPS',
      status: 'warning',
      evidenceType: 'configuration',
      summary: `Visiting http://${targetHost} did not redirect automatically to encrypted https://${targetHost}.`,
      whyItMatters: 'Visitors who type the domain without https:// may remain on an unencrypted connection.',
      recommendation: 'Configure a permanent 301 redirect from HTTP (port 80) to HTTPS (port 443) and enable HSTS.',
    });
  } else if (httpRedirectsToHttps === 'yes') {
    additionalChecks.push({
      id: 'http_redirects_https',
      title: 'HTTP Automatically Upgrades to HTTPS',
      status: 'passed',
      evidenceType: 'verification',
      summary: `Plain HTTP requests to ${targetHost} redirect automatically to encrypted HTTPS.`,
      whyItMatters: 'Protects users who enter a bare domain name without typing https://.',
    });
  }

  const headers = analyzeHttpHeaders(redirectSummary?.finalHeaders, { isHttps });

  // Add summarized header configuration checks so every check is trackable
  const detectedHeadersCount = headers.filter((h) => h.status === 'detected').length;
  const misconfiguredHeaders = headers.filter((h) => h.status === 'misconfigured');
  const missingHeaders = headers.filter((h) => h.status === 'missing');

  if (httpResponseObserved) {
    if (misconfiguredHeaders.length > 0) {
      additionalChecks.push({
        id: 'security_headers_misconfigured',
        title: `Weak or Misconfigured Security Headers (${misconfiguredHeaders.length})`,
        status: 'warning',
        evidenceType: 'configuration',
        summary: `Observed misconfigurations in: ${misconfiguredHeaders.map((h) => h.headerName).join(', ')}.`,
        whyItMatters: 'Weak header directives can silently negate browser protections against XSS, clickjacking, or transport downgrade.',
        recommendation: misconfiguredHeaders[0]?.recommendation,
      });
    }
    if (missingHeaders.length > 0) {
      additionalChecks.push({
        id: 'security_headers_missing',
        title: `Missing HTTP Security Headers (${missingHeaders.length} of ${headers.length})`,
        status: 'info',
        evidenceType: 'configuration',
        summary: `${detectedHeadersCount} of ${headers.length} checked security headers were configured; missing: ${missingHeaders.map((h) => h.headerName).join(', ')}.`,
        whyItMatters: 'Security headers harden browsers against script injection, clickjacking, and data leakage. Missing headers alone do not indicate a malicious site.',
        recommendation: missingHeaders[0]?.recommendation,
      });
    } else if (detectedHeadersCount === headers.length) {
      additionalChecks.push({
        id: 'security_headers_strong',
        title: 'HTTP Security Headers Configured',
        status: 'passed',
        evidenceType: 'configuration',
        summary: `All ${headers.length} inspected HTTP security headers were detected with valid settings.`,
      });
    }
  } else {
    additionalChecks.push({
      id: 'security_headers_unavailable',
      title: 'HTTP Security Headers Not Checked',
      status: 'unavailable',
      evidenceType: 'configuration',
      summary: 'Live HTTP response headers could not be retrieved from the destination server.',
    });
  }

  const cookies = analyzeSetCookieHeaders(redirectSummary?.setCookieHeaders, {
    inspected: httpResponseObserved,
    isHttps,
  });

  if (cookies.inspected && cookies.cookieCount > 0) {
    const insecureCookies = cookies.cookies.filter((c) => c.issues.length > 0);
    if (insecureCookies.length > 0) {
      additionalChecks.push({
        id: 'cookies_weak_attributes',
        title: `Observable Cookies Missing Security Flags (${insecureCookies.length})`,
        status: 'warning',
        evidenceType: 'configuration',
        summary: `Observable Set-Cookie header(s) (${insecureCookies.map((c) => c.name).join(', ')}) lack recommended Secure, HttpOnly, or SameSite attributes.`,
        whyItMatters: 'Missing cookie flags increase exposure to network interception, script theft, or cross-site request forgery.',
        recommendation: 'Set Secure, HttpOnly, and SameSite=Lax (or Strict) on sensitive cookies returned by the server.',
      });
    } else {
      additionalChecks.push({
        id: 'cookies_hardened',
        title: `Observable Cookies Properly Flagged (${cookies.cookieCount})`,
        status: 'passed',
        evidenceType: 'configuration',
        summary: `All ${cookies.cookieCount} observable Set-Cookie header(s) included Secure, HttpOnly, and valid SameSite attributes.`,
      });
    }
  }

  const mixedContent = detectMixedContent(redirectSummary?.htmlSnippet, isHttps);
  if (mixedContent.checked && mixedContent.activeCount > 0) {
    additionalChecks.push({
      id: 'mixed_content_active',
      title: `Active Mixed HTTP Content Detected (${mixedContent.activeCount})`,
      status: 'warning',
      evidenceType: 'configuration',
      summary: mixedContent.summary,
      whyItMatters: 'Loading scripts or frames over plain HTTP inside an HTTPS page undermines encryption integrity.',
      recommendation: 'Update embedded script, frame, and form URLs to HTTPS.',
    });
  } else if (mixedContent.checked && mixedContent.passiveCount > 0) {
    additionalChecks.push({
      id: 'mixed_content_passive',
      title: `Passive Mixed HTTP Resources (${mixedContent.passiveCount})`,
      status: 'info',
      evidenceType: 'configuration',
      summary: mixedContent.summary,
      recommendation: 'Serve all stylesheets and media assets over HTTPS.',
    });
  } else if (mixedContent.checked) {
    additionalChecks.push({
      id: 'mixed_content_clean',
      title: 'No Mixed HTTP/HTTPS Content Observed',
      status: 'passed',
      evidenceType: 'configuration',
      summary: mixedContent.summary,
    });
  }

  const tlsHttps: TlsHttpsAnalysis = {
    httpsUsed: isHttps,
    connectionSecure,
    tlsValid,
    issuer: certInfo?.issuer,
    subject: certInfo?.subject,
    validFrom: certInfo?.validFrom,
    validTo: certInfo?.validTo,
    daysRemaining: certInfo?.daysRemaining,
    httpRedirectsToHttps,
    status: tlsStatus,
    summary: tlsSummary,
  };

  const threatIntel = buildThreatIntelDisplay(providers);

  // Build prioritized actionable recommendations
  const recommendations: string[] = [];
  if (!isHttps || !tlsValid) {
    recommendations.push('Use valid HTTPS with a trusted, unexpired TLS certificate across all pages.');
  }
  if (httpRedirectsToHttps === 'no') {
    recommendations.push('Redirect all plain HTTP requests automatically to HTTPS.');
  }
  for (const h of [...misconfiguredHeaders, ...missingHeaders]) {
    if (h.recommendation && recommendations.length < 7) {
      recommendations.push(`${h.headerName}: ${h.recommendation}`);
    }
  }
  if (cookies.cookies.some((c) => c.issues.length > 0)) {
    recommendations.push('Add Secure, HttpOnly, and SameSite=Lax (or Strict) attributes to server-set cookies.');
  }
  if (mixedContent.activeCount > 0 || mixedContent.passiveCount > 0) {
    recommendations.push('Upgrade embedded http:// subresources to https:// to eliminate mixed content.');
  }

  return {
    analysis: {
      targetHost,
      inspectedUrl,
      httpResponseObserved,
      httpStatusCode: redirectSummary?.finalStatusCode,
      tlsHttps,
      headers,
      cookies,
      mixedContent,
      dnsSignals,
      threatIntel,
      recommendations,
    },
    additionalChecks,
  };
}
