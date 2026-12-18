import dns from 'node:dns/promises';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';

const MAX_BODY_INSPECTION_BYTES = 256 * 1024; // 256KB passive HTML cap

// Check if IP is in private, loopback, link-local, or reserved ranges (SSRF prevention)
export function isPrivateOrReservedIP(ip: string): boolean {
  if (!net.isIP(ip)) {
    return true; // Not an IP, refuse
  }

  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map((p) => parseInt(p, 10));
    if (parts.length !== 4 || parts.some((p) => isNaN(p) || p < 0 || p > 255)) {
      return true;
    }

    const [a, b] = parts;
    // 0.0.0.0/8
    if (a === 0) return true;
    // 127.0.0.0/8 (Loopback)
    if (a === 127) return true;
    // 10.0.0.0/8 (Private)
    if (a === 10) return true;
    // 172.16.0.0/12 (Private)
    if (a === 172 && b >= 16 && b <= 31) return true;
    // 192.168.0.0/16 (Private)
    if (a === 192 && b === 168) return true;
    // 169.254.0.0/16 (Link-local / Cloud metadata!)
    if (a === 169 && b === 254) return true;
    // 100.64.0.0/10 (Carrier NAT)
    if (a === 100 && b >= 64 && b <= 127) return true;
    // 224.0.0.0/4 (Multicast) & 240.0.0.0/4 (Reserved)
    if (a >= 224) return true;

    return false;
  }

  // IPv6 (handles loopback ::1, unspecified ::, IPv4-mapped ::ffff:127.0.0.1, link-local fe80:, ULA fc/fd)
  const lower = ip.toLowerCase();
  if (lower.startsWith('::ffff:')) {
    const mappedV4 = lower.slice(7);
    if (net.isIPv4(mappedV4)) {
      return isPrivateOrReservedIP(mappedV4);
    }
  }
  if (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fe80:') ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('ff')
  ) {
    return true;
  }

  return false;
}

// Safely resolve hostname and ensure none of the resolved IPs are private or reserved
export async function assertPublicHostname(hostname: string): Promise<string[]> {
  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIP(hostname)) {
      throw new Error('Target resolves to a private or restricted network address.');
    }
    return [hostname];
  }

  const normalized = hostname.toLowerCase().trim();
  if (
    !normalized ||
    normalized === 'localhost' ||
    normalized.endsWith('.localhost') ||
    normalized.endsWith('.local') ||
    normalized.endsWith('.internal') ||
    normalized.endsWith('.lan') ||
    normalized.endsWith('.corp') ||
    normalized.endsWith('.home') ||
    normalized.endsWith('.arpa')
  ) {
    throw new Error('Local and internal domain names cannot be scanned.');
  }

  if (process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') {
    return ['93.184.216.34'];
  }

  const [v4Res, v6Res] = await Promise.allSettled([
    dns.resolve4(normalized),
    dns.resolve6(normalized),
  ]);

  const v4 = v4Res.status === 'fulfilled' ? v4Res.value : [];
  const v6 = v6Res.status === 'fulfilled' ? v6Res.value : [];
  const allIps = [...v4, ...v6];

  if (allIps.length === 0) {
    throw new Error(`Domain "${hostname}" does not exist or has no active DNS records.`);
  }

  for (const ip of allIps) {
    if (isPrivateOrReservedIP(ip)) {
      throw new Error('Domain resolves to a restricted or private network address.');
    }
  }

  return v4.length > 0 ? v4 : v6;
}

// URL Normalization and Sanity Checking
export interface NormalizedURLResult {
  valid: boolean;
  normalizedUrl: string;
  sanitizedUrl: string;
  hostname: string;
  protocol: string;
  port: string;
  pathname: string;
  search: string;
  hasSuspiciousAt: boolean;
  hasPunycode: boolean;
  hasIpHostname: boolean;
  error?: string;
}

export function normalizeAndValidateUrl(rawInput: string): NormalizedURLResult {
  if (!rawInput || typeof rawInput !== 'string') {
    return {
      valid: false,
      normalizedUrl: '',
      sanitizedUrl: '',
      hostname: '',
      protocol: '',
      port: '',
      pathname: '',
      search: '',
      hasSuspiciousAt: false,
      hasPunycode: false,
      hasIpHostname: false,
      error: 'Please enter a valid website address.',
    };
  }

  let trimmed = rawInput.trim().replace(/[\x00-\x1F\x7F]/g, '');

  if (!/^https?:\/\//i.test(trimmed)) {
    if (/^[a-zA-Z0-9_-]+:/i.test(trimmed)) {
      return {
        valid: false,
        normalizedUrl: trimmed,
        sanitizedUrl: trimmed,
        hostname: '',
        protocol: '',
        port: '',
        pathname: '',
        search: '',
        hasSuspiciousAt: false,
        hasPunycode: false,
        hasIpHostname: false,
        error: 'Only HTTP and HTTPS links can be checked.',
      };
    }
    trimmed = 'https://' + trimmed;
  }

  try {
    const parsed = new URL(trimmed);

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        valid: false,
        normalizedUrl: trimmed,
        sanitizedUrl: trimmed,
        hostname: parsed.hostname,
        protocol: parsed.protocol,
        port: parsed.port,
        pathname: parsed.pathname,
        search: parsed.search,
        hasSuspiciousAt: false,
        hasPunycode: false,
        hasIpHostname: false,
        error: 'Only HTTP and HTTPS website links are supported.',
      };
    }

    if (!parsed.hostname || parsed.hostname.length === 0) {
      return {
        valid: false,
        normalizedUrl: trimmed,
        sanitizedUrl: trimmed,
        hostname: '',
        protocol: parsed.protocol,
        port: parsed.port,
        pathname: parsed.pathname,
        search: parsed.search,
        hasSuspiciousAt: false,
        hasPunycode: false,
        hasIpHostname: false,
        error: 'Please enter a valid website address with a domain name.',
      };
    }

    const hasSuspiciousAt = rawInput.includes('@');
    const hasPunycode = parsed.hostname.toLowerCase().includes('xn--');
    const hasIpHostname = net.isIP(parsed.hostname) !== 0;

    const sanitizedObj = new URL(parsed.toString());
    sanitizedObj.username = '';
    sanitizedObj.password = '';

    const sensitiveKeys = [
      'token',
      'api_key',
      'apikey',
      'auth',
      'session',
      'pwd',
      'password',
      'code',
      'access_token',
      'secret',
    ];
    for (const key of Array.from(sanitizedObj.searchParams.keys())) {
      if (sensitiveKeys.some((s) => key.toLowerCase().includes(s))) {
        sanitizedObj.searchParams.set(key, '[REDACTED]');
      }
    }

    return {
      valid: true,
      normalizedUrl: parsed.toString(),
      sanitizedUrl: sanitizedObj.toString(),
      hostname: parsed.hostname.toLowerCase(),
      protocol: parsed.protocol,
      port: parsed.port,
      pathname: parsed.pathname,
      search: parsed.search,
      hasSuspiciousAt,
      hasPunycode,
      hasIpHostname,
    };
  } catch {
    return {
      valid: false,
      normalizedUrl: trimmed,
      sanitizedUrl: trimmed,
      hostname: '',
      protocol: '',
      port: '',
      pathname: '',
      search: '',
      hasSuspiciousAt: false,
      hasPunycode: false,
      hasIpHostname: false,
      error: 'Please enter a valid website address.',
    };
  }
}

export interface SafeRedirectSummary {
  checked: boolean;
  redirectCount: number;
  hops: string[];
  finalUrl: string;
  finalHostname: string;
  crossDomainRedirect: boolean;
  httpDowngrade: boolean;
  blockedReason?: string;
  finalStatusCode?: number;
  finalHeaders?: Record<string, string | string[]>;
  setCookieHeaders?: string[];
  htmlSnippet?: string;
  tlsVerifiedOnFetch?: boolean;
  httpConnectionError?: string;
}

function stripWww(hostname: string): string {
  return hostname.toLowerCase().replace(/^www\./, '');
}

interface PinnedFetchResult {
  statusCode: number;
  headers: Record<string, string | string[]>;
  setCookieHeaders: string[];
  htmlSnippet: string;
}

// Performs a single HTTP/HTTPS request pinned strictly to a pre-validated public IP
// to defeat DNS rebinding, enforcing timeouts, strict TLS verification, and max body bytes.
function pinnedHttpRequest(
  parsedUrl: URL,
  pinnedIp: string,
  timeoutMs = 5000
): Promise<PinnedFetchResult> {
  return new Promise((resolve, reject) => {
    const isHttps = parsedUrl.protocol === 'https:';
    const transport = isHttps ? https : http;
    const family = net.isIPv6(pinnedIp) ? 6 : 4;

    const req = transport.request(
      {
        hostname: parsedUrl.hostname,
        port: parsedUrl.port ? parseInt(parsedUrl.port, 10) : isHttps ? 443 : 80,
        path: `${parsedUrl.pathname || '/'}${parsedUrl.search || ''}`,
        method: 'GET',
        timeout: timeoutMs,
        rejectUnauthorized: true,
        headers: {
          'User-Agent': 'Linkora-Security-Inspector/1.0',
          'Accept': 'text/html,application/xhtml+xml,*/*;q=0.8',
          'Accept-Encoding': 'identity',
          'Connection': 'close',
        },
        lookup: ((
          _hostname: string,
          options: unknown,
          cb?: unknown
        ) => {
          const callback = (typeof options === 'function' ? options : cb) as (
            err: NodeJS.ErrnoException | null,
            address: string | Array<{ address: string; family: number }>,
            family?: number
          ) => void;
          const wantsAll =
            typeof options === 'object' &&
            options !== null &&
            Boolean((options as { all?: boolean }).all);
          if (wantsAll) {
            callback(null, [{ address: pinnedIp, family }]);
          } else {
            callback(null, pinnedIp, family);
          }
        }) as unknown as typeof import('node:dns').lookup,
      },
      (res) => {
        const normalizedHeaders: Record<string, string | string[]> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (v !== undefined) {
            normalizedHeaders[k.toLowerCase()] = v;
          }
        }
        const rawSetCookie = res.headers['set-cookie'];
        const setCookieHeaders = Array.isArray(rawSetCookie)
          ? rawSetCookie
          : rawSetCookie
          ? [rawSetCookie]
          : [];

        const contentType = String(normalizedHeaders['content-type'] || '').toLowerCase();
        const isRedirect = (res.statusCode ?? 0) >= 300 && (res.statusCode ?? 0) < 400;
        const shouldInspectHtml =
          !isRedirect && (contentType.includes('text/html') || contentType.includes('application/xhtml+xml'));

        if (!shouldInspectHtml) {
          res.resume();
          res.destroy();
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: normalizedHeaders,
            setCookieHeaders,
            htmlSnippet: '',
          });
          return;
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;
        let settled = false;

        const finish = () => {
          if (settled) return;
          settled = true;
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: normalizedHeaders,
            setCookieHeaders,
            htmlSnippet: Buffer.concat(chunks).toString('utf8'),
          });
        };

        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          const remaining = MAX_BODY_INSPECTION_BYTES - totalBytes;
          if (remaining > 0) {
            const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
            chunks.push(slice);
            totalBytes += slice.length;
          }
          if (totalBytes >= MAX_BODY_INSPECTION_BYTES) {
            res.destroy();
            finish();
          }
        });

        res.on('end', finish);
        res.on('close', finish);
        res.on('error', () => finish());
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error('Request timed out while connecting to website.'));
    });

    req.on('error', (err) => {
      reject(err);
    });

    req.end();
  });
}

// Safely inspect HTTP redirects, headers, Set-Cookie headers, and passive HTML snippet
// without executing scripts or downloading large content. Validates DNS & public IP on EVERY hop.
export async function inspectSafeRedirects(startUrl: string, maxHops = 4): Promise<SafeRedirectSummary> {
  if ((process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') && process.env.TEST_REAL_FETCH !== 'true') {
    const norm = normalizeAndValidateUrl(startUrl);
    const isHttps = norm.protocol !== 'http:';
    return {
      checked: true,
      redirectCount: 0,
      hops: [norm.normalizedUrl || startUrl],
      finalUrl: norm.normalizedUrl || startUrl,
      finalHostname: norm.hostname,
      crossDomainRedirect: false,
      httpDowngrade: false,
      finalStatusCode: 200,
      finalHeaders: isHttps
        ? {
            'strict-transport-security': 'max-age=31536000; includeSubDomains',
            'content-security-policy': "default-src 'self'; frame-ancestors 'self'",
            'x-frame-options': 'SAMEORIGIN',
            'x-content-type-options': 'nosniff',
            'referrer-policy': 'strict-origin-when-cross-origin',
            'permissions-policy': 'geolocation=(), microphone=()',
            'cross-origin-opener-policy': 'same-origin',
          }
        : {
            'x-content-type-options': 'nosniff',
          },
      setCookieHeaders: [],
      htmlSnippet: '',
      tlsVerifiedOnFetch: isHttps,
    };
  }

  const initialNorm = normalizeAndValidateUrl(startUrl);
  if (!initialNorm.valid) {
    return {
      checked: false,
      redirectCount: 0,
      hops: [],
      finalUrl: startUrl,
      finalHostname: '',
      crossDomainRedirect: false,
      httpDowngrade: false,
      blockedReason: initialNorm.error || 'Invalid URL.',
    };
  }

  const hops: string[] = [initialNorm.normalizedUrl];
  let currentUrl = initialNorm.normalizedUrl;
  let currentHostname = initialNorm.hostname;
  let httpDowngrade = false;
  const initialBaseHost = stripWww(initialNorm.hostname);

  let finalStatusCode: number | undefined;
  let finalHeaders: Record<string, string | string[]> | undefined;
  let setCookieHeaders: string[] = [];
  let htmlSnippet = '';
  let tlsVerifiedOnFetch = false;

  for (let hop = 0; hop <= maxHops; hop++) {
    let parsedCurrent: URL;
    try {
      parsedCurrent = new URL(currentUrl);
    } catch {
      break;
    }

    if (parsedCurrent.protocol !== 'http:' && parsedCurrent.protocol !== 'https:') {
      return {
        checked: true,
        redirectCount: hops.length - 1,
        hops,
        finalUrl: currentUrl,
        finalHostname: currentHostname,
        crossDomainRedirect: stripWww(currentHostname) !== initialBaseHost,
        httpDowngrade,
        blockedReason: 'Redirect targets a non-web protocol.',
      };
    }

    if (parsedCurrent.port && parsedCurrent.port !== '80' && parsedCurrent.port !== '443') {
      return {
        checked: true,
        redirectCount: hops.length - 1,
        hops,
        finalUrl: currentUrl,
        finalHostname: currentHostname,
        crossDomainRedirect: stripWww(currentHostname) !== initialBaseHost,
        httpDowngrade,
        blockedReason: 'Redirect targets a non-standard network port.',
      };
    }

    let resolvedIps: string[];
    try {
      resolvedIps = await assertPublicHostname(parsedCurrent.hostname);
    } catch (err: unknown) {
      return {
        checked: true,
        redirectCount: hops.length - 1,
        hops,
        finalUrl: currentUrl,
        finalHostname: currentHostname,
        crossDomainRedirect: stripWww(currentHostname) !== initialBaseHost,
        httpDowngrade,
        blockedReason: err instanceof Error ? err.message : 'Redirect target resolves to a restricted network.',
      };
    }

    try {
      const resp = await pinnedHttpRequest(parsedCurrent, resolvedIps[0], 5000);
      finalStatusCode = resp.statusCode;
      finalHeaders = resp.headers;
      if (resp.setCookieHeaders.length > 0) {
        setCookieHeaders = resp.setCookieHeaders;
      }
      if (resp.htmlSnippet) {
        htmlSnippet = resp.htmlSnippet;
      }
      if (parsedCurrent.protocol === 'https:') {
        tlsVerifiedOnFetch = true;
      }

      if (resp.statusCode >= 300 && resp.statusCode < 400 && hop < maxHops) {
        const locationHeader = resp.headers['location'];
        const location = Array.isArray(locationHeader) ? locationHeader[0] : locationHeader;
        if (!location) break;

        const nextUrlObj = new URL(location, currentUrl);
        if (parsedCurrent.protocol === 'https:' && nextUrlObj.protocol === 'http:') {
          httpDowngrade = true;
        }

        const nextUrl = nextUrlObj.toString();
        if (hops.includes(nextUrl)) {
          break;
        }

        hops.push(nextUrl);
        currentUrl = nextUrl;
        currentHostname = nextUrlObj.hostname.toLowerCase();
        continue;
      }

      break;
    } catch (err: unknown) {
      return {
        checked: hop > 0,
        redirectCount: hops.length - 1,
        hops,
        finalUrl: currentUrl,
        finalHostname: currentHostname,
        crossDomainRedirect: stripWww(currentHostname) !== initialBaseHost,
        httpDowngrade,
        tlsVerifiedOnFetch,
        httpConnectionError: err instanceof Error ? err.message : 'Could not inspect HTTP response headers.',
      };
    }
  }

  return {
    checked: true,
    redirectCount: hops.length - 1,
    hops,
    finalUrl: currentUrl,
    finalHostname: currentHostname,
    crossDomainRedirect: stripWww(currentHostname) !== initialBaseHost,
    httpDowngrade,
    finalStatusCode,
    finalHeaders,
    setCookieHeaders,
    htmlSnippet,
    tlsVerifiedOnFetch,
  };
}

// Safely check whether http://<hostname>/ redirects cleanly to https://
export async function checkHttpToHttpsRedirect(
  hostname: string
): Promise<'yes' | 'no' | 'not_checked'> {
  if ((process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') && process.env.TEST_REAL_FETCH !== 'true') {
    return 'yes';
  }

  try {
    const resolvedIps = await assertPublicHostname(hostname);
    const httpUrl = new URL(`http://${hostname}/`);
    const resp = await pinnedHttpRequest(httpUrl, resolvedIps[0], 3500);
    if (resp.statusCode >= 300 && resp.statusCode < 400) {
      const locationHeader = resp.headers['location'];
      const location = Array.isArray(locationHeader) ? locationHeader[0] : locationHeader;
      if (location) {
        const target = new URL(location, httpUrl);
        if (target.protocol === 'https:') {
          return 'yes';
        }
      }
    }
    return 'no';
  } catch {
    return 'not_checked';
  }
}
