// Shared types across backend and frontend

export type VerdictType =
  | 'MALICIOUS'
  | 'SUSPICIOUS'
  | 'LIKELY SAFE'
  | 'UNABLE TO VERIFY';

export type RiskLevel = 'critical' | 'medium' | 'low' | 'unknown';

export type RiskCategory =
  | 'Low Risk'
  | 'Moderate Risk'
  | 'High Risk'
  | 'Critical Risk'
  | 'Unable to Verify';

export type ScanType = 'url' | 'qr' | 'email' | 'domain';

export type EvidenceType = 'threat_intel' | 'heuristic' | 'verification' | 'configuration';

export type CheckDisplayStatus = 'passed' | 'warning' | 'failed' | 'info' | 'unavailable';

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
  status: CheckDisplayStatus;
  evidenceType: EvidenceType;
  summary: string;
  recommendation?: string;
  whyItMatters?: string;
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

export interface ScoreEvidenceItem {
  id: string;
  label: string;
  category: 'threat_intel' | 'transport' | 'headers' | 'cookies' | 'domain_url' | 'email';
  points: number;
  reason: string;
}

export interface ScoreBreakdownSummary {
  passedCount: number;
  warningCount: number;
  failedCount: number;
  notCheckedCount: number;
  coverageNote?: string;
  formulaNote: string;
  evidence: ScoreEvidenceItem[];
}

export type HeaderAnalysisStatus = 'detected' | 'missing' | 'misconfigured' | 'not_checked';

export interface HttpHeaderAnalysis {
  headerName: string;
  displayName: string;
  status: HeaderAnalysisStatus;
  checkStatus: CheckDisplayStatus;
  observedValue?: string;
  purpose: string;
  whyItMatters: string;
  recommendation?: string;
  issueDetail?: string;
}

export interface CookieSecurityItem {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: 'Strict' | 'Lax' | 'None' | 'Missing' | 'Invalid';
  domain?: string;
  path?: string;
  status: CheckDisplayStatus;
  missingAttributes: string[];
  issues: string[];
}

export interface CookieSecurityAnalysis {
  inspected: boolean;
  cookieCount: number;
  cookies: CookieSecurityItem[];
  scopeNote: string;
}

export interface TlsHttpsAnalysis {
  httpsUsed: boolean;
  connectionSecure: boolean;
  tlsValid: boolean;
  issuer?: string;
  subject?: string;
  validFrom?: string;
  validTo?: string;
  daysRemaining?: number;
  httpRedirectsToHttps: 'yes' | 'no' | 'not_checked';
  status: CheckDisplayStatus;
  summary: string;
}

export interface MixedContentAnalysis {
  checked: boolean;
  status: CheckDisplayStatus;
  activeCount: number;
  passiveCount: number;
  examples: string[];
  summary: string;
}

export interface DnsDomainSignals {
  resolvedIpCount: number;
  primaryIp?: string;
  mxRecordsCount: number;
  nsCount: number;
  hasSpfRecord: boolean;
  hasDmarcRecord: boolean;
  domainAgeDays?: number;
  registrationDate?: string;
  redirectCount: number;
  crossDomainRedirect: boolean;
  httpDowngrade: boolean;
  finalDestinationHost?: string;
}

export interface ThreatIntelDisplayItem {
  name: string;
  status: 'clean' | 'malicious' | 'suspicious' | 'not_checked';
  summary: string;
}

export interface WebsiteSecurityAnalysis {
  targetHost: string;
  inspectedUrl: string;
  httpResponseObserved: boolean;
  httpStatusCode?: number;
  tlsHttps: TlsHttpsAnalysis;
  headers: HttpHeaderAnalysis[];
  cookies: CookieSecurityAnalysis;
  mixedContent: MixedContentAnalysis;
  dnsSignals: DnsDomainSignals;
  threatIntel: ThreatIntelDisplayItem[];
  recommendations: string[];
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
  riskScore?: number | null;
  riskCategory?: RiskCategory;
  scoreBreakdown?: ScoreBreakdownSummary;
  verdictDescription: string;
  explanation: UserExplanation;
  checks: SecurityCheckItem[];
  verificationSummary: VerificationSummary;
  websiteSecurity?: WebsiteSecurityAnalysis;
  metadata: Record<string, unknown>;
  savedToDatabase?: boolean;
}

export interface ScanHistoryItem {
  id: string;
  scanType: ScanType;
  sanitizedInput: string;
  verdict: VerdictType;
  riskLevel: RiskLevel;
  riskScore?: number | null;
  riskCategory?: RiskCategory;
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

// ============================================================================
// Cybersecurity Tools Lab Types
// ============================================================================

export interface HeaderAnalyzerResult {
  requestedUrl: string;
  finalUrl: string;
  finalHostname: string;
  statusCode: number | null;
  httpsUsed: boolean;
  tlsVerifiedOnFetch: boolean;
  httpRedirectsToHttps: 'yes' | 'no' | 'not_checked';
  redirectCount: number;
  hops: string[];
  crossDomainRedirect: boolean;
  httpDowngrade: boolean;
  passedCount: number;
  warningCount: number;
  headers: HttpHeaderAnalysis[];
  rawSecurityHeaderNames: string[];
  summary: string;
}

export interface DnsRecordMx {
  exchange: string;
  priority: number;
}

export interface DnsRecordCaa {
  critical: number;
  issue?: string;
  issuewild?: string;
  iodef?: string;
}

export interface DnsLookupResult {
  domain: string;
  queriedAt: string;
  records: {
    A: string[];
    AAAA: string[];
    MX: DnsRecordMx[];
    TXT: string[];
    NS: string[];
    CNAME: string[];
    CAA: DnsRecordCaa[];
  };
  hasSpf: boolean;
  hasDmarc: boolean;
  dmarcRecord?: string;
  spfRecord?: string;
  privateIpWarning: boolean;
  totalRecordsCount: number;
  notes: string[];
}

export interface ReputationProviderResult {
  provider: string;
  name: string;
  status: 'clean' | 'malicious' | 'suspicious' | 'unavailable' | 'unconfigured' | 'error';
  threatType?: string;
  details: string;
  latencyMs?: number;
}

export interface ReputationLookupResult {
  target: string;
  targetType: 'ip' | 'domain';
  normalizedTarget: string;
  resolvedIps: string[];
  registrationDate?: string;
  domainAgeDays?: number;
  verdict: 'clean' | 'suspicious' | 'flagged' | 'insufficient_data';
  verdictLabel: string;
  summary: string;
  checkedProvidersCount: number;
  providers: ReputationProviderResult[];
  limitations: string[];
}

// ============================================================================
// Incident Response Workflow Types
// ============================================================================

export type IncidentCategory =
  | 'phishing_email'
  | 'malicious_link'
  | 'account_compromise'
  | 'malware_infection'
  | 'data_breach'
  | 'suspicious_login'
  | 'lost_device';

export type IncidentSeverity = 'low' | 'medium' | 'high' | 'critical';

export type IncidentStatus =
  | 'reported'
  | 'investigating'
  | 'contained'
  | 'recovering'
  | 'resolved';

export interface IncidentTimelineEntry {
  id: string;
  timestamp: string;
  actor: string;
  summary: string;
}

export interface IncidentEvidenceAttachment {
  id: string;
  filename: string;
  mimeType: string;
  sizeBytes: number;
  excerpt: string;
  addedAt: string;
}

export interface IncidentRecord {
  id: string;
  userId: string;
  title: string;
  category: IncidentCategory;
  severity: IncidentSeverity;
  status: IncidentStatus;
  occurredAt: string;
  affectedAsset: string;
  description: string;
  evidenceNotes: string;
  evidenceFiles: IncidentEvidenceAttachment[];
  completedSteps: number[];
  timeline: IncidentTimelineEntry[];
  createdAt: string;
  updatedAt: string;
}

export interface IncidentPlaybook {
  category: IncidentCategory;
  label: string;
  summary: string;
  safeContainmentActions: string[];
  evidenceToPreserve: string[];
  escalationGuidance: string;
}

// ============================================================================
// Cyber Awareness Center Types
// ============================================================================

export type AwarenessTopicId =
  | 'phishing'
  | 'passwords_mfa'
  | 'social_engineering'
  | 'safe_browsing'
  | 'qr_scams'
  | 'email_attachments'
  | 'public_wifi'
  | 'mobile_security'
  | 'online_banking'
  | 'ai_deepfakes'
  | 'data_privacy'
  | 'ransomware';

export interface AwarenessQuizQuestion {
  id: string;
  prompt: string;
  options: string[];
  correctIndex: number;
  explanation: string;
}

export interface AwarenessTopic {
  id: AwarenessTopicId;
  title: string;
  shortDescription: string;
  explanation: string;
  realisticExample: string;
  warningSigns: string[];
  whatToDo: string[];
  whatToAvoid: string[];
  safetyChecklist: string[];
  quiz: AwarenessQuizQuestion[];
}

export interface AwarenessScenarioChoice {
  id: string;
  label: string;
  isSafe: boolean;
  feedback: string;
}

export interface AwarenessScenario {
  id: string;
  title: string;
  context: string;
  prompt: string;
  choices: AwarenessScenarioChoice[];
}

export interface AwarenessQuizScoreRecord {
  score: number;
  total: number;
  passed: boolean;
  completedAt: string;
}

export interface AwarenessProgressState {
  completedTopicIds: AwarenessTopicId[];
  quizResults: Record<string, AwarenessQuizScoreRecord>;
  completedScenarioIds: string[];
  updatedAt?: string;
}
