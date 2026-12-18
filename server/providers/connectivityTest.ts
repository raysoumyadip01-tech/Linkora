import { GoogleGenAI } from '@google/genai';
import { getDatabaseStatus } from '../db/client.ts';

export interface ProviderConnectivityResult {
  provider: string;
  name: string;
  envVar: string;
  configured: boolean;
  status: 'connected' | 'unconfigured' | 'auth_failed' | 'rate_limited' | 'error';
  httpStatus?: number;
  latencyMs?: number;
  message: string;
  documentationUrl: string;
}

export async function runAllProviderConnectivityTests(): Promise<ProviderConnectivityResult[]> {
  const results: ProviderConnectivityResult[] = [];

  // 1. Google Web Risk
  const webRiskKey = process.env.GOOGLE_WEB_RISK_API_KEY;
  if (!webRiskKey || webRiskKey.trim() === '' || webRiskKey.includes('YOUR_')) {
    results.push({
      provider: 'google_web_risk',
      name: 'Google Web Risk',
      envVar: 'GOOGLE_WEB_RISK_API_KEY',
      configured: false,
      status: 'unconfigured',
      message: 'Secret GOOGLE_WEB_RISK_API_KEY is not set in environment secrets.',
      documentationUrl: 'https://docs.cloud.google.com/web-risk/docs/lookup-api',
    });
  } else {
    const start = Date.now();
    try {
      const endpoint = `https://webrisk.googleapis.com/v1/uris:search?key=${encodeURIComponent(webRiskKey.trim())}&uri=https://google.com&threatTypes=MALWARE`;
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 6000);

      const resp = await fetch(endpoint, {
        headers: { 'User-Agent': 'PhishGuard-AI/1.0 (connectivity-test)' },
        signal: controller.signal,
      });
      clearTimeout(timeout);
      const latencyMs = Date.now() - start;

      if (resp.status === 200) {
        results.push({
          provider: 'google_web_risk',
          name: 'Google Web Risk',
          envVar: 'GOOGLE_WEB_RISK_API_KEY',
          configured: true,
          status: 'connected',
          httpStatus: 200,
          latencyMs,
          message: 'Real API call succeeded. Google Web Risk lookup is operational.',
          documentationUrl: 'https://docs.cloud.google.com/web-risk/docs/lookup-api',
        });
      } else if (resp.status === 400 || resp.status === 403) {
        results.push({
          provider: 'google_web_risk',
          name: 'Google Web Risk',
          envVar: 'GOOGLE_WEB_RISK_API_KEY',
          configured: true,
          status: 'auth_failed',
          httpStatus: resp.status,
          latencyMs,
          message: `Authentication failed (HTTP ${resp.status}). Ensure Web Risk API is enabled in your Google Cloud project.`,
          documentationUrl: 'https://docs.cloud.google.com/web-risk/docs/lookup-api',
        });
      } else if (resp.status === 429) {
        results.push({
          provider: 'google_web_risk',
          name: 'Google Web Risk',
          envVar: 'GOOGLE_WEB_RISK_API_KEY',
          configured: true,
          status: 'rate_limited',
          httpStatus: 429,
          latencyMs,
          message: 'Google Web Risk quota exceeded.',
          documentationUrl: 'https://docs.cloud.google.com/web-risk/docs/lookup-api',
        });
      } else {
        results.push({
          provider: 'google_web_risk',
          name: 'Google Web Risk',
          envVar: 'GOOGLE_WEB_RISK_API_KEY',
          configured: true,
          status: 'error',
          httpStatus: resp.status,
          latencyMs,
          message: `Endpoint returned HTTP status ${resp.status}.`,
          documentationUrl: 'https://docs.cloud.google.com/web-risk/docs/lookup-api',
        });
      }
    } catch (err: unknown) {
      results.push({
        provider: 'google_web_risk',
        name: 'Google Web Risk',
        envVar: 'GOOGLE_WEB_RISK_API_KEY',
        configured: true,
        status: 'error',
        latencyMs: Date.now() - start,
        message: err instanceof Error ? err.message : 'Network connection timed out.',
        documentationUrl: 'https://docs.cloud.google.com/web-risk/docs/lookup-api',
      });
    }
  }

  // 2. URLhaus (abuse.ch)
  const urlhausKey = process.env.URLHAUS_AUTH_KEY;
  if (!urlhausKey || urlhausKey.trim() === '' || urlhausKey.includes('YOUR_')) {
    results.push({
      provider: 'urlhaus',
      name: 'URLhaus (abuse.ch)',
      envVar: 'URLHAUS_AUTH_KEY',
      configured: false,
      status: 'unconfigured',
      message: 'Secret URLHAUS_AUTH_KEY is not set in environment secrets.',
      documentationUrl: 'https://urlhaus.abuse.ch/api/',
    });
  } else {
    const start = Date.now();
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 6000);

      const params = new URLSearchParams();
      params.append('url', 'https://google.com');

      const resp = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'Auth-Key': urlhausKey.trim(),
          'User-Agent': 'PhishGuard-AI/1.0 (connectivity-test)',
        },
        body: params.toString(),
        signal: controller.signal,
      });
      clearTimeout(timeout);
      const latencyMs = Date.now() - start;

      if (resp.status === 200) {
        results.push({
          provider: 'urlhaus',
          name: 'URLhaus (abuse.ch)',
          envVar: 'URLHAUS_AUTH_KEY',
          configured: true,
          status: 'connected',
          httpStatus: 200,
          latencyMs,
          message: 'Real API call succeeded. abuse.ch URLhaus threat lookup is operational.',
          documentationUrl: 'https://urlhaus.abuse.ch/api/',
        });
      } else if (resp.status === 401 || resp.status === 403) {
        results.push({
          provider: 'urlhaus',
          name: 'URLhaus (abuse.ch)',
          envVar: 'URLHAUS_AUTH_KEY',
          configured: true,
          status: 'auth_failed',
          httpStatus: resp.status,
          latencyMs,
          message: `URLhaus Auth-Key rejected (HTTP ${resp.status}). Check your abuse.ch API key.`,
          documentationUrl: 'https://urlhaus.abuse.ch/api/',
        });
      } else {
        results.push({
          provider: 'urlhaus',
          name: 'URLhaus (abuse.ch)',
          envVar: 'URLHAUS_AUTH_KEY',
          configured: true,
          status: 'error',
          httpStatus: resp.status,
          latencyMs,
          message: `URLhaus endpoint returned HTTP status ${resp.status}.`,
          documentationUrl: 'https://urlhaus.abuse.ch/api/',
        });
      }
    } catch (err: unknown) {
      results.push({
        provider: 'urlhaus',
        name: 'URLhaus (abuse.ch)',
        envVar: 'URLHAUS_AUTH_KEY',
        configured: true,
        status: 'error',
        latencyMs: Date.now() - start,
        message: err instanceof Error ? err.message : 'Connection timed out.',
        documentationUrl: 'https://urlhaus.abuse.ch/api/',
      });
    }
  }

  // 3. VirusTotal v3
  const vtKey = process.env.VIRUSTOTAL_API_KEY;
  if (!vtKey || vtKey.trim() === '' || vtKey.includes('YOUR_')) {
    results.push({
      provider: 'virustotal',
      name: 'VirusTotal v3',
      envVar: 'VIRUSTOTAL_API_KEY',
      configured: false,
      status: 'unconfigured',
      message: 'Secret VIRUSTOTAL_API_KEY is not set in environment secrets.',
      documentationUrl: 'https://docs.virustotal.com/',
    });
  } else {
    const start = Date.now();
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 6000);

      // Query current user API quota/status endpoint in VirusTotal v3
      const resp = await fetch('https://www.virustotal.com/api/v3/users/current', {
        headers: {
          'x-apikey': vtKey.trim(),
          'Accept': 'application/json',
          'User-Agent': 'PhishGuard-AI/1.0',
        },
        signal: controller.signal,
      });
      clearTimeout(timeout);
      const latencyMs = Date.now() - start;

      if (resp.status === 200) {
        results.push({
          provider: 'virustotal',
          name: 'VirusTotal v3',
          envVar: 'VIRUSTOTAL_API_KEY',
          configured: true,
          status: 'connected',
          httpStatus: 200,
          latencyMs,
          message: 'VirusTotal v3 credentials verified. User account & quota active.',
          documentationUrl: 'https://docs.virustotal.com/',
        });
      } else if (resp.status === 401 || resp.status === 403) {
        results.push({
          provider: 'virustotal',
          name: 'VirusTotal v3',
          envVar: 'VIRUSTOTAL_API_KEY',
          configured: true,
          status: 'auth_failed',
          httpStatus: resp.status,
          latencyMs,
          message: `VirusTotal API key rejected (HTTP ${resp.status}). Check key format in secrets.`,
          documentationUrl: 'https://docs.virustotal.com/',
        });
      } else {
        results.push({
          provider: 'virustotal',
          name: 'VirusTotal v3',
          envVar: 'VIRUSTOTAL_API_KEY',
          configured: true,
          status: 'error',
          httpStatus: resp.status,
          latencyMs,
          message: `VirusTotal returned status HTTP ${resp.status}.`,
          documentationUrl: 'https://docs.virustotal.com/',
        });
      }
    } catch (err: unknown) {
      results.push({
        provider: 'virustotal',
        name: 'VirusTotal v3',
        envVar: 'VIRUSTOTAL_API_KEY',
        configured: true,
        status: 'error',
        latencyMs: Date.now() - start,
        message: err instanceof Error ? err.message : 'VirusTotal connection timed out.',
        documentationUrl: 'https://docs.virustotal.com/',
      });
    }
  }

  // 4. AbuseIPDB
  const abuseKey = process.env.ABUSEIPDB_API_KEY;
  if (!abuseKey || abuseKey.trim() === '' || abuseKey.includes('YOUR_')) {
    results.push({
      provider: 'abuseipdb',
      name: 'AbuseIPDB',
      envVar: 'ABUSEIPDB_API_KEY',
      configured: false,
      status: 'unconfigured',
      message: 'Secret ABUSEIPDB_API_KEY is not set in environment secrets.',
      documentationUrl: 'https://docs.abuseipdb.com/',
    });
  } else {
    const start = Date.now();
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 6000);

      // Lightweight check of standard public DNS server (8.8.8.8)
      const resp = await fetch('https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90', {
        headers: {
          'Key': abuseKey.trim(),
          'Accept': 'application/json',
          'User-Agent': 'PhishGuard-AI/1.0',
        },
        signal: controller.signal,
      });
      clearTimeout(timeout);
      const latencyMs = Date.now() - start;

      if (resp.status === 200) {
        results.push({
          provider: 'abuseipdb',
          name: 'AbuseIPDB',
          envVar: 'ABUSEIPDB_API_KEY',
          configured: true,
          status: 'connected',
          httpStatus: 200,
          latencyMs,
          message: 'AbuseIPDB API key verified successfully.',
          documentationUrl: 'https://docs.abuseipdb.com/',
        });
      } else if (resp.status === 401 || resp.status === 403) {
        results.push({
          provider: 'abuseipdb',
          name: 'AbuseIPDB',
          envVar: 'ABUSEIPDB_API_KEY',
          configured: true,
          status: 'auth_failed',
          httpStatus: resp.status,
          latencyMs,
          message: `AbuseIPDB key rejected (HTTP ${resp.status}). Check key format in secrets.`,
          documentationUrl: 'https://docs.abuseipdb.com/',
        });
      } else {
        results.push({
          provider: 'abuseipdb',
          name: 'AbuseIPDB',
          envVar: 'ABUSEIPDB_API_KEY',
          configured: true,
          status: 'error',
          httpStatus: resp.status,
          latencyMs,
          message: `AbuseIPDB returned HTTP status ${resp.status}.`,
          documentationUrl: 'https://docs.abuseipdb.com/',
        });
      }
    } catch (err: unknown) {
      results.push({
        provider: 'abuseipdb',
        name: 'AbuseIPDB',
        envVar: 'ABUSEIPDB_API_KEY',
        configured: true,
        status: 'error',
        latencyMs: Date.now() - start,
        message: err instanceof Error ? err.message : 'AbuseIPDB request timed out.',
        documentationUrl: 'https://docs.abuseipdb.com/',
      });
    }
  }

  // 6. Gemini AI Safety Explainer
  const geminiKey = process.env.GEMINI_API_KEY;
  if (!geminiKey || geminiKey.trim() === '' || geminiKey.includes('MY_GEMINI_API_KEY')) {
    results.push({
      provider: 'gemini_explainer',
      name: 'Gemini AI Safety Explainer',
      envVar: 'GEMINI_API_KEY',
      configured: false,
      status: 'unconfigured',
      message: 'GEMINI_API_KEY is not configured. Falling back to structured deterministic output.',
      documentationUrl: 'https://ai.google.dev/',
    });
  } else {
    const start = Date.now();
    try {
      const ai = new GoogleGenAI({
        apiKey: geminiKey.trim(),
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });

      const ping = await ai.interactions.create({
        model: 'gemini-3.5-flash-lite',
        input: 'Ping',
        store: false,
      });

      results.push({
        provider: 'gemini_explainer',
        name: 'Gemini AI Safety Explainer',
        envVar: 'GEMINI_API_KEY',
        configured: true,
        status: 'connected',
        latencyMs: Date.now() - start,
        message: 'Gemini Interactions API is verified and ready for consumer summaries.',
        documentationUrl: 'https://ai.google.dev/',
      });
    } catch (err: unknown) {
      results.push({
        provider: 'gemini_explainer',
        name: 'Gemini AI Safety Explainer',
        envVar: 'GEMINI_API_KEY',
        configured: true,
        status: 'auth_failed',
        latencyMs: Date.now() - start,
        message: err instanceof Error ? err.message : 'Gemini API call failed.',
        documentationUrl: 'https://ai.google.dev/',
      });
    }
  }

  // 7. Neon PostgreSQL Database
  const dbStatus = await getDatabaseStatus();
  results.push({
    provider: 'neon_postgres',
    name: 'Neon PostgreSQL Database',
    envVar: 'DATABASE_URL',
    configured: dbStatus.connected,
    status: dbStatus.connected ? 'connected' : 'unconfigured',
    message: dbStatus.message,
    documentationUrl: 'https://neon.tech/docs',
  });

  return results;
}
