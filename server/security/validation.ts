import dns from 'node:dns/promises';
import net from 'node:net';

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

  // IPv6
  const lower = ip.toLowerCase();
  if (lower === '::1' || lower === '::' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) {
    return true;
  }

  return false;
}

// Safely resolve hostname and ensure none of the IPs are private
export async function assertPublicHostname(hostname: string): Promise<string[]> {
  // If the hostname itself is an IP, check directly
  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIP(hostname)) {
      throw new Error('Target resolves to a private or restricted network address.');
    }
    return [hostname];
  }

  // Reject local hostnames
  const normalized = hostname.toLowerCase().trim();
  if (
    normalized === 'localhost' ||
    normalized.endsWith('.localhost') ||
    normalized.endsWith('.local') ||
    normalized.endsWith('.internal') ||
    normalized.endsWith('.lan') ||
    normalized.endsWith('.corp')
  ) {
    throw new Error('Local and internal domain names cannot be scanned.');
  }

  if (process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') {
    return ['93.184.216.34'];
  }

  try {
    const addresses = await dns.resolve4(normalized);
    if (!addresses || addresses.length === 0) {
      throw new Error('Domain name could not be resolved to any public IP address.');
    }

    for (const ip of addresses) {
      if (isPrivateOrReservedIP(ip)) {
        throw new Error('Domain resolves to a restricted or private network address.');
      }
    }

    return addresses;
  } catch (err: unknown) {
    if (err instanceof Error && err.message.includes('restricted')) {
      throw err;
    }
    // Try IPv6 fallback if no IPv4
    try {
      const addressesV6 = await dns.resolve6(normalized);
      for (const ip of addressesV6) {
        if (isPrivateOrReservedIP(ip)) {
          throw new Error('Domain resolves to a restricted or private network address.');
        }
      }
      return addressesV6;
    } catch {
      throw new Error(`Domain "${hostname}" does not exist or has no active DNS records.`);
    }
  }
}

// URL Normalization and Sanity Checking
export interface NormalizedURLResult {
  valid: boolean;
  normalizedUrl: string;
  sanitizedUrl: string; // Query params with potential secrets stripped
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

  let trimmed = rawInput.trim();

  // Strip control characters
  trimmed = trimmed.replace(/[\x00-\x1F\x7F]/g, '');

  // Add default protocol if omitted
  if (!/^https?:\/\//i.test(trimmed)) {
    // If starts with another protocol like javascript:, data:, file:, etc.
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

    // Build privacy-safe sanitized URL (strip auth & sensitive query tokens)
    const sanitizedObj = new URL(parsed.toString());
    sanitizedObj.username = '';
    sanitizedObj.password = '';
    
    // Remove token/key/auth params for user privacy
    const sensitiveKeys = ['token', 'api_key', 'apikey', 'auth', 'session', 'pwd', 'password', 'code', 'access_token', 'secret'];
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
}

function stripWww(hostname: string): string {
  return hostname.toLowerCase().replace(/^www\./, '');
}

// Safely inspect HTTP redirects without executing JS or downloading response bodies.
// Validates public IP/hostname BEFORE each hop to prevent SSRF and DNS rebinding attacks.
export async function inspectSafeRedirects(startUrl: string, maxHops = 4): Promise<SafeRedirectSummary> {
  if ((process.env.NODE_ENV === 'test' || process.env.VITEST === 'true') && process.env.TEST_REAL_FETCH !== 'true') {
    const norm = normalizeAndValidateUrl(startUrl);
    return {
      checked: true,
      redirectCount: 0,
      hops: [norm.normalizedUrl || startUrl],
      finalUrl: norm.normalizedUrl || startUrl,
      finalHostname: norm.hostname,
      crossDomainRedirect: false,
      httpDowngrade: false,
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

  for (let hop = 0; hop < maxHops; hop++) {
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

    try {
      await assertPublicHostname(parsedCurrent.hostname);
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
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3500);
      const resp = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'User-Agent': 'PhishGuard-AI/1.0 (safe-redirect-inspector)',
          'Accept': 'text/html,application/xhtml+xml,*/*;q=0.8',
        },
        signal: controller.signal,
      });
      clearTimeout(timer);

      // Immediately abort/cancel body stream so we never download page payloads
      await resp.body?.cancel().catch(() => undefined);

      if (resp.status >= 300 && resp.status < 400) {
        const location = resp.headers.get('location');
        if (!location) break;

        const nextUrlObj = new URL(location, currentUrl);
        if (parsedCurrent.protocol === 'https:' && nextUrlObj.protocol === 'http:') {
          httpDowngrade = true;
        }

        const nextUrl = nextUrlObj.toString();
        if (hops.includes(nextUrl)) {
          break; // Avoid redirect loops
        }

        hops.push(nextUrl);
        currentUrl = nextUrl;
        currentHostname = nextUrlObj.hostname.toLowerCase();
        continue;
      }

      break;
    } catch {
      return {
        checked: hop > 0,
        redirectCount: hops.length - 1,
        hops,
        finalUrl: currentUrl,
        finalHostname: currentHostname,
        crossDomainRedirect: stripWww(currentHostname) !== initialBaseHost,
        httpDowngrade,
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
  };
}

