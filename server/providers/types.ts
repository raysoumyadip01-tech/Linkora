import type { ProviderFinding } from '../types/index.ts';

export interface ThreatProvider {
  name: string;
  isConfigured(): boolean;
  isEnabled(): boolean;
  checkUrl(url: string, hostname: string, resolvedIps?: string[]): Promise<ProviderFinding>;
}

export interface ProviderDiagnostic {
  provider: string;
  name: string;
  envVar: string;
  configured: boolean;
  enabled: boolean;
  status: 'configured' | 'unconfigured' | 'disabled' | 'error';
  documentationUrl: string;
  notes: string;
}
