import type { ThreatProvider } from './types.ts';
import type { ProviderFinding } from '../types/index.ts';
import { isPrivateOrReservedIP } from '../security/validation.ts';
import { fetchWithTimeoutAndRetry, TTLCache } from './httpClient.ts';

const abuseCache = new TTLCache<ProviderFinding>(200);
const CACHE_TTL_MS = 5 * 60 * 1000;

export class AbuseIPDBProvider implements ThreatProvider {
  name = 'AbuseIPDB';

  isConfigured(): boolean {
    const key = process.env.ABUSEIPDB_API_KEY;
    return !!key && key.trim() !== '' && !key.includes('YOUR_');
  }

  isEnabled(): boolean {
    return this.isConfigured() && process.env.ENABLE_ABUSEIPDB !== 'false';
  }

  async checkUrl(_url: string, _hostname: string, resolvedIps?: string[]): Promise<ProviderFinding> {
    if (!resolvedIps || resolvedIps.length === 0) {
      return {
        provider: 'abuseipdb',
        name: this.name,
        status: 'unavailable',
        details: 'No public host IP address was resolved for IP reputation checking.',
      };
    }
    return this.checkIp(resolvedIps[0]);
  }

  async checkIp(targetIp: string): Promise<ProviderFinding> {
    const start = Date.now();
    const apiKey = process.env.ABUSEIPDB_API_KEY?.trim();

    if (!this.isConfigured() || !apiKey) {
      return {
        provider: 'abuseipdb',
        name: this.name,
        status: 'unconfigured',
        details: 'Host IP reputation lookup is not configured.',
      };
    }

    if (!this.isEnabled()) {
      return {
        provider: 'abuseipdb',
        name: this.name,
        status: 'unavailable',
        details: 'Host IP reputation lookup is disabled.',
      };
    }

    if (isPrivateOrReservedIP(targetIp)) {
      return {
        provider: 'abuseipdb',
        name: this.name,
        status: 'unavailable',
        details: 'Private or internal network addresses cannot be checked externally.',
        latencyMs: Date.now() - start,
      };
    }

    const cached = abuseCache.get(targetIp);
    if (cached) return cached;

    try {
      const endpoint = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(targetIp)}&maxAgeInDays=90`;
      const resp = await fetchWithTimeoutAndRetry(
        endpoint,
        {
          method: 'GET',
          headers: {
            'Key': apiKey,
            'Accept': 'application/json',
            'User-Agent': 'PhishGuard-AI/1.0',
          },
        },
        { timeoutMs: 5500, retries: 1 }
      );

      const latencyMs = Date.now() - start;

      if (!resp.ok) {
        console.warn(`[PhishGuard Provider] AbuseIPDB unavailable (HTTP ${resp.status}).`);
        return {
          provider: 'abuseipdb',
          name: this.name,
          status: 'unavailable',
          details: 'Host IP reputation service is temporarily unavailable.',
          latencyMs,
        };
      }

      const data = (await resp.json()) as {
        data?: {
          abuseConfidenceScore?: number;
          totalReports?: number;
        };
      };

      const score = data.data?.abuseConfidenceScore ?? 0;
      const reports = data.data?.totalReports ?? 0;

      if (score >= 75) {
        const malFinding: ProviderFinding = {
          provider: 'abuseipdb',
          name: this.name,
          status: 'malicious',
          threatType: 'High-abuse hosting IP',
          details: `Hosting server IP (${targetIp}) has ${reports} recent abuse reports indicating severe malicious infrastructure activity.`,
          latencyMs,
        };
        abuseCache.set(targetIp, malFinding, CACHE_TTL_MS);
        return malFinding;
      }

      if (score >= 25 || (score >= 10 && reports >= 5)) {
        const suspFinding: ProviderFinding = {
          provider: 'abuseipdb',
          name: this.name,
          status: 'suspicious',
          threatType: 'Reported hosting IP',
          details: `Hosting server IP (${targetIp}) has ${reports} recent abuse reports from network defenders.`,
          latencyMs,
        };
        abuseCache.set(targetIp, suspFinding, CACHE_TTL_MS);
        return suspFinding;
      }

      const cleanFinding: ProviderFinding = {
        provider: 'abuseipdb',
        name: this.name,
        status: 'clean',
        details: `Hosting server IP (${targetIp}) shows low abuse report history.`,
        latencyMs,
      };
      abuseCache.set(targetIp, cleanFinding, CACHE_TTL_MS);
      return cleanFinding;
    } catch (err: unknown) {
      const isTimeout = err instanceof Error && err.name === 'AbortError';
      console.warn(`[PhishGuard Provider] AbuseIPDB check ${isTimeout ? 'timed out' : 'failed'}.`);
      return {
        provider: 'abuseipdb',
        name: this.name,
        status: 'unavailable',
        details: isTimeout ? 'Host IP reputation lookup timed out.' : 'Host IP reputation lookup could not be reached.',
        latencyMs: Date.now() - start,
      };
    }
  }
}
