import type { ThreatProvider } from './types.ts';
import type { ProviderFinding } from '../types/index.ts';
import { fetchWithTimeoutAndRetry, TTLCache } from './httpClient.ts';

const urlhausCache = new TTLCache<ProviderFinding>(200);
const CACHE_TTL_MS = 3 * 60 * 1000;

export class URLhausProvider implements ThreatProvider {
  name = 'URLhaus';

  isConfigured(): boolean {
    const key = process.env.URLHAUS_AUTH_KEY;
    return !!key && key.trim() !== '' && !key.includes('YOUR_');
  }

  isEnabled(): boolean {
    return this.isConfigured() && process.env.ENABLE_URLHAUS !== 'false';
  }

  async checkUrl(url: string): Promise<ProviderFinding> {
    return this.queryEndpoint('https://urlhaus-api.abuse.ch/v1/url/', 'url', url);
  }

  async checkHost(hostname: string): Promise<ProviderFinding> {
    return this.queryEndpoint('https://urlhaus-api.abuse.ch/v1/host/', 'host', hostname);
  }

  private async queryEndpoint(endpoint: string, paramName: 'url' | 'host', value: string): Promise<ProviderFinding> {
    const start = Date.now();
    const authKey = process.env.URLHAUS_AUTH_KEY?.trim();

    if (!this.isConfigured() || !authKey) {
      return {
        provider: 'urlhaus',
        name: this.name,
        status: 'unconfigured',
        details: 'Malware feed is not configured.',
      };
    }

    if (!this.isEnabled()) {
      return {
        provider: 'urlhaus',
        name: this.name,
        status: 'unavailable',
        details: 'Malware feed is disabled.',
      };
    }

    const cacheKey = `${paramName}:${value}`;
    const cached = urlhausCache.get(cacheKey);
    if (cached) return cached;

    try {
      const params = new URLSearchParams();
      params.append(paramName, value);

      const resp = await fetchWithTimeoutAndRetry(
        endpoint,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'Auth-Key': authKey,
            'User-Agent': 'PhishGuard-AI/1.0',
          },
          body: params.toString(),
        },
        { timeoutMs: 5500, retries: 1 }
      );

      const latencyMs = Date.now() - start;

      if (!resp.ok) {
        console.warn(`[PhishGuard Provider] URLhaus unavailable (HTTP ${resp.status}).`);
        return {
          provider: 'urlhaus',
          name: this.name,
          status: 'unavailable',
          details: 'Malware distribution lookup is temporarily unavailable.',
          latencyMs,
        };
      }

      const data = (await resp.json()) as {
        query_status?: string;
        threat?: string;
        url_status?: string;
        tags?: string[];
        urls?: Array<{ url_status?: string; threat?: string }>;
      };

      if (data.query_status === 'ok') {
        const threatDesc = data.threat || data.urls?.[0]?.threat || 'Malware distribution';
        const tagsDesc = data.tags && data.tags.length > 0 ? ` (${data.tags.slice(0, 3).join(', ')})` : '';
        const finding: ProviderFinding = {
          provider: 'urlhaus',
          name: this.name,
          status: 'malicious',
          threatType: threatDesc,
          details: `Confirmed malware distribution record found${tagsDesc}.`,
          latencyMs,
        };
        urlhausCache.set(cacheKey, finding, CACHE_TTL_MS);
        return finding;
      }

      if (data.query_status === 'no_results') {
        const cleanFinding: ProviderFinding = {
          provider: 'urlhaus',
          name: this.name,
          status: 'clean',
          details: 'No malware distribution activity listed for this target.',
          latencyMs,
        };
        urlhausCache.set(cacheKey, cleanFinding, CACHE_TTL_MS);
        return cleanFinding;
      }

      return {
        provider: 'urlhaus',
        name: this.name,
        status: 'unavailable',
        details: 'Malware lookup returned an inconclusive response.',
        latencyMs,
      };
    } catch (err: unknown) {
      const latencyMs = Date.now() - start;
      const isTimeout = err instanceof Error && err.name === 'AbortError';
      console.warn(`[PhishGuard Provider] URLhaus check ${isTimeout ? 'timed out' : 'failed'}.`);
      return {
        provider: 'urlhaus',
        name: this.name,
        status: 'unavailable',
        details: isTimeout ? 'Malware lookup timed out.' : 'Malware lookup could not be reached.',
        latencyMs,
      };
    }
  }
}
