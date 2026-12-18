import type { ThreatProvider } from './types.ts';
import type { ProviderFinding } from '../types/index.ts';
import { fetchWithTimeoutAndRetry, TTLCache } from './httpClient.ts';

const webRiskCache = new TTLCache<ProviderFinding>(200);
const CACHE_TTL_MS = 3 * 60 * 1000;

export class GoogleWebRiskProvider implements ThreatProvider {
  name = 'Google Web Risk';

  isConfigured(): boolean {
    const key = process.env.GOOGLE_WEB_RISK_API_KEY;
    return !!key && key.trim() !== '' && !key.includes('YOUR_');
  }

  isEnabled(): boolean {
    return this.isConfigured() && process.env.ENABLE_WEB_RISK !== 'false';
  }

  async checkUrl(url: string): Promise<ProviderFinding> {
    const start = Date.now();
    const apiKey = process.env.GOOGLE_WEB_RISK_API_KEY?.trim();

    if (!this.isConfigured() || !apiKey) {
      return {
        provider: 'google_web_risk',
        name: this.name,
        status: 'unconfigured',
        details: 'External threat feed is not configured.',
      };
    }

    if (!this.isEnabled()) {
      return {
        provider: 'google_web_risk',
        name: this.name,
        status: 'unavailable',
        details: 'External threat feed is disabled.',
      };
    }

    const cached = webRiskCache.get(url);
    if (cached) return cached;

    try {
      const endpoint = new URL('https://webrisk.googleapis.com/v1/uris:search');
      endpoint.searchParams.set('key', apiKey);
      endpoint.searchParams.set('uri', url);
      endpoint.searchParams.append('threatTypes', 'SOCIAL_ENGINEERING');
      endpoint.searchParams.append('threatTypes', 'MALWARE');
      endpoint.searchParams.append('threatTypes', 'UNWANTED_SOFTWARE');

      const resp = await fetchWithTimeoutAndRetry(
        endpoint.toString(),
        {
          method: 'GET',
          headers: {
            'Accept': 'application/json',
            'User-Agent': 'PhishGuard-AI/1.0',
          },
        },
        { timeoutMs: 5500, retries: 1 }
      );

      const latencyMs = Date.now() - start;

      if (!resp.ok) {
        if (resp.status === 400 || resp.status === 401 || resp.status === 403) {
          console.warn(`[PhishGuard Provider] Google Web Risk unavailable (HTTP ${resp.status}).`);
          return {
            provider: 'google_web_risk',
            name: this.name,
            status: 'unavailable',
            details: 'External threat lookup could not be authenticated.',
            latencyMs,
          };
        }
        if (resp.status === 429) {
          console.warn('[PhishGuard Provider] Google Web Risk rate limit reached (HTTP 429).');
          return {
            provider: 'google_web_risk',
            name: this.name,
            status: 'unavailable',
            details: 'External threat lookup reached its request limit.',
            latencyMs,
          };
        }
        return {
          provider: 'google_web_risk',
          name: this.name,
          status: 'unavailable',
          details: 'External threat lookup service did not respond normally.',
          latencyMs,
        };
      }

      const data = (await resp.json()) as { threat?: { threatTypes?: string[] } };

      if (data.threat && Array.isArray(data.threat.threatTypes) && data.threat.threatTypes.length > 0) {
        const types = data.threat.threatTypes.join(', ');
        const finding: ProviderFinding = {
          provider: 'google_web_risk',
          name: this.name,
          status: 'malicious',
          threatType: types,
          details: `Flagged in web threat intelligence records (${types}).`,
          latencyMs,
        };
        webRiskCache.set(url, finding, CACHE_TTL_MS);
        return finding;
      }

      const cleanFinding: ProviderFinding = {
        provider: 'google_web_risk',
        name: this.name,
        status: 'clean',
        details: 'No known phishing or malware match found in web threat records.',
        latencyMs,
      };
      webRiskCache.set(url, cleanFinding, CACHE_TTL_MS);
      return cleanFinding;
    } catch (err: unknown) {
      const latencyMs = Date.now() - start;
      const isTimeout = err instanceof Error && err.name === 'AbortError';
      console.warn(`[PhishGuard Provider] Google Web Risk check ${isTimeout ? 'timed out' : 'failed'}.`);
      return {
        provider: 'google_web_risk',
        name: this.name,
        status: 'unavailable',
        details: isTimeout ? 'External threat lookup timed out.' : 'External threat lookup could not be reached.',
        latencyMs,
      };
    }
  }
}
