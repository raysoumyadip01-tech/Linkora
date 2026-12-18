// Shared types across backend and frontend

export type VerdictType =
  | 'MALICIOUS'
  | 'SUSPICIOUS'
  | 'LIKELY SAFE'
  | 'UNABLE TO VERIFY';

export type RiskLevel = 'critical' | 'medium' | 'low' | 'unknown';

export type ScanType = 'url' | 'qr' | 'email' | 'domain';

export type EvidenceType = 'threat_intel' | 'heuristic' | 'verification';

export interface ProviderFinding {
  provider: string;
  name: string;
  status: 'clean' | 'malicious' | 'suspicious' | 'unavailable' | 'unconfigured' | 'error';
  threatType?: string;
  details?: string;
  referenceUrl?: string;
  latencyMs?: number;
}

export interface SecurityCheckItem {
  id: string;
  title: string;
  status: 'passed' | 'warning' | 'failed' | 'info' | 'unavailable';
  evidenceType: EvidenceType;
  summary: string;
}

export interface UserExplanation {
  overallAssessment: string;
  mainFindings: string[];
  whyProduced: string;
  recommendedAction: string;
  verificationLimitations: string;
  aiEnhanced?: boolean;
}

export interface VerificationSummary {
  completedChecks: number;
  unavailableChecks: number;
  confirmedThreats: number;
}

export interface RedirectInspectionResult {
  checked: boolean;
  redirectCount: number;
  hops: string[];
  finalUrl: string;
  crossDomainRedirect: boolean;
  httpDowngrade: boolean;
  blockedReason?: string;
}

export interface ScanResultPayload {
  id: string;
  scanType: ScanType;
  sanitizedInput: string;
  timestamp: string;
  verdict: VerdictType;
  riskLevel: RiskLevel;
  verdictDescription: string;
  explanation: UserExplanation;
  checks: SecurityCheckItem[];
  verificationSummary: VerificationSummary;
  metadata: Record<string, unknown>;
  savedToDatabase?: boolean;
}

export interface ScanHistoryItem {
  id: string;
  scanType: ScanType;
  sanitizedInput: string;
  verdict: VerdictType;
  riskLevel: RiskLevel;
  evidenceSummary: string;
  findingsHighlight: string[];
  createdAt: string;
  details?: ScanResultPayload;
}

export interface UserProfile {
  id: string;
  email: string;
  fullName: string | null;
  createdAt: string;
}

export interface UserPreferences {
  theme: 'light' | 'dark';
}

export interface DatabaseStatus {
  connected: boolean;
  type: 'neon-postgresql' | 'local-sqlite' | 'unconfigured';
  message: string;
  totalScansRecorded?: number;
}
