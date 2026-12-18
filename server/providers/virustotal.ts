import type { ThreatProvider } from './types.ts';
import type { ProviderFinding } from '../types/index.ts';
import { fetchWithTimeoutAndRetry, TTLCache } from './httpClient.ts';
import { isPrivateOrReservedIP } from '../security/validation.ts';

const vtCache = new TTLCache<ProviderFinding>(300);
const CACHE_TTL_MS = 5 * 60 * 1000;
let rateLimitCooldownUntil = 0;

interface VirusTotalStats {
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
}

export class VirusTotalProvider implements ThreatProvider {
  name = 'VirusTotal';

  isConfigured(): boolean {
    const key = process.env.VIRUSTOTAL_API_KEY;
    return !!key && key.trim() !== '' && !key.includes('YOUR_');
  }

  isEnabled(): boolean {
    // Enabled automatically whenever VIRUSTOTAL_API_KEY is configured, unless explicitly disabled
    return this.isConfigured() && process.env.ENABLE_VIRUSTOTAL !== 'false';
  }

  async checkUrl(url: string, hostname?: string): Promise<ProviderFinding> {
    const urlId = Buffer.from(url)
      .toString('base64')
      .replace(/=/g, '')
      .replace(/\+/g, '-')
      .replace(/\//g, '_');

    const urlResult = await this.queryVtEndpoint(`url:${url}`, `https://www.virustotal.com/api/v3/urls/${urlId}`, 'URL');

    // If the exact URL hasn't been analyzed yet (indicated by domain fallback signal), also check domain reputation
    if (urlResult.status === 'clean' && urlResult.details === 'VT_NOT_FOUND_CHECK_DOMAIN' && hostname) {
      return this.checkDomain(hostname);
    }

    if (urlResult.details === 'VT_NOT_FOUND_CHECK_DOMAIN') {
      return {
        ...urlResult,
        details: 'No prior threat detections recorded in multi-engine reputation checks.',
      };
    }

    return urlResult;
  }

  async checkDomain(domain: string): Promise<ProviderFinding> {
    const cleanDomain = domain.toLowerCase().trim();
    return this.queryVtEndpoint(
      `domain:${cleanDomain}`,
      `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(cleanDomain)}`,
      'Domain'
    );
  }

  async checkIp(ip: string): Promise<ProviderFinding> {
    if (isPrivateOrReservedIP(ip)) {
      return {
        provider: 'virustotal',
        name: this.name,
        status: 'unavailable',
        details: 'Private or reserved IP addresses are not queried externally.',
      };
    }
    return this.queryVtEndpoint(
      `ip:${ip}`,
      `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`,
      'Host IP'
    );
  }

  private async queryVtEndpoint(
    cacheKey: string,
    endpoint: string,
    scopeLabel: 'URL' | 'Domain' | 'Host IP'
  ): Promise<ProviderFinding> {
    const start = Date.now();
    const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();

    if (!this.isConfigured() || !apiKey) {
      return {
        provider: 'virustotal',
        name: this.name,
        status: 'unconfigured',
        details: 'Multi-engine reputation service is not configured.',
      };
    }

    if (!this.isEnabled()) {
      return {
        provider: 'virustotal',
        name: this.name,
        status: 'unavailable',
        details: 'Multi-engine reputation service is disabled.',
      };
    }

    const cached = vtCache.get(cacheKey);
    if (cached) return cached;

    if (Date.now() < rateLimitCooldownUntil) {
      return {
        provider: 'virustotal',
        name: this.name,
        status: 'unavailable',
        details: 'Reputation service is temporarily cooling down after rate limits.',
      };
    }

    try {
      const resp = await fetchWithTimeoutAndRetry(
        endpoint,
        {
          method: 'GET',
          headers: {
            'x-apikey': apiKey,
            'Accept': 'application/json',
            'User-Agent': 'PhishGuard-AI/1.0',
          },
        },
        { timeoutMs: 6000, retries: 1 }
      );

      const latencyMs = Date.now() - start;

      if (resp.status === 404) {
        if (scopeLabel === 'URL') {
          return {
            provider: 'virustotal',
            name: this.name,
            status: 'clean',
            details: 'VT_NOT_FOUND_CHECK_DOMAIN',
            latencyMs,
          };
        }
        const notFoundFinding: ProviderFinding = {
          provider: 'virustotal',
          name: this.name,
          status: 'clean',
          details: `No malicious reports found in ${scopeLabel.toLowerCase()} reputation records.`,
          latencyMs,
        };
        vtCache.set(cacheKey, notFoundFinding, CACHE_TTL_MS);
        return notFoundFinding;
      }

      if (resp.status === 429) {
        rateLimitCooldownUntil = Date.now() + 60 * 1000;
        console.warn('[PhishGuard Provider] VirusTotal rate limit reached (HTTP 429). Entering 60s cooldown.');
        return {
          provider: 'virustotal',
          name: this.name,
          status: 'unavailable',
          details: 'Reputation check temporarily reached its rate limit.',
          latencyMs,
        };
      }

      if (!resp.ok) {
        console.warn(`[PhishGuard Provider] VirusTotal unavailable (HTTP ${resp.status}).`);
        return {
          provider: 'virustotal',
          name: this.name,
          status: 'unavailable',
          details: 'Multi-engine reputation lookup is temporarily unavailable.',
          latencyMs,
        };
      }

      const data = (await resp.json()) as {
        data?: {
          attributes?: {
            last_analysis_stats?: VirusTotalStats;
            reputation?: number;
          };
        };
      };

      const stats = data.data?.attributes?.last_analysis_stats;
      const maliciousCount = stats?.malicious ?? 0;
      const suspiciousCount = stats?.suspicious ?? 0;

      if (maliciousCount >= 2) {
        const malFinding: ProviderFinding = {
          provider: 'virustotal',
          name: this.name,
          status: 'malicious',
          threatType: 'Multi-engine malicious detection',
          details: `${maliciousCount} security scanners flagged this ${scopeLabel.toLowerCase()} as malicious.`,
          latencyMs,
        };
        vtCache.set(cacheKey, malFinding, CACHE_TTL_MS);
        return malFinding;
      }

      if (maliciousCount === 1 || suspiciousCount >= 2) {
        const suspFinding: ProviderFinding = {
          provider: 'virustotal',
          name: this.name,
          status: 'suspicious',
          threatType: 'Elevated reputation risk',
          details: `${maliciousCount + suspiciousCount} security scanners flagged concerning activity for this ${scopeLabel.toLowerCase()}.`,
          latencyMs,
        };
        vtCache.set(cacheKey, suspFinding, CACHE_TTL_MS);
        return suspFinding;
      }

      const cleanFinding: ProviderFinding = {
        provider: 'virustotal',
        name: this.name,
        status: 'clean',
        details: `No malicious detections found in ${scopeLabel.toLowerCase()} reputation checks.`,
        latencyMs,
      };
      vtCache.set(cacheKey, cleanFinding, CACHE_TTL_MS);
      return cleanFinding;
    } catch (err: unknown) {
      const isTimeout = err instanceof Error && err.name === 'AbortError';
      console.warn(`[PhishGuard Provider] VirusTotal check ${isTimeout ? 'timed out' : 'failed'}.`);
      return {
        provider: 'virustotal',
        name: this.name,
        status: 'unavailable',
        details: isTimeout ? 'Reputation lookup timed out.' : 'Reputation lookup failed to connect.',
        latencyMs: Date.now() - start,
      };
    }
  }
}

export function resetVirusTotalCooldownForTests(): void {
  rateLimitCooldownUntil = 0;
}
