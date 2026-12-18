import React, { useState } from 'react';
import {
  Download,
  RotateCcw,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Info,
  Copy,
  Check,
  Shield,
  HelpCircle,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import { VerdictBadge } from './VerdictBadge.tsx';
import { WebsiteSecurityReport } from './WebsiteSecurityReport.tsx';
import { generatePdfReport } from '../utils/pdfGenerator.ts';
import type {
  ScanResultPayload,
  EvidenceType,
  RiskCategory,
  CheckDisplayStatus,
} from '../../server/types/index.ts';

interface ScanResultCardProps {
  result: ScanResultPayload;
  onReset: () => void;
  isSignedIn?: boolean;
}

function getScoreVisuals(score: number | null | undefined, category: RiskCategory | undefined) {
  if (score === null || score === undefined || category === 'Unable to Verify') {
    return {
      stroke: '#76543B',
      barBg: 'bg-[#76543B]',
      textCls: 'text-[#76543B] dark:text-[#C69A6D]',
      label: category || 'Unable to Verify',
    };
  }
  if (score <= 20) {
    return {
      stroke: '#166534',
      barBg: 'bg-[#166534] dark:bg-[#22C55E]',
      textCls: 'text-[#166534] dark:text-[#86EFAC]',
      label: category || 'Low Risk',
    };
  }
  if (score <= 40) {
    return {
      stroke: '#B45309',
      barBg: 'bg-[#D97706] dark:bg-[#F59E0B]',
      textCls: 'text-[#92400E] dark:text-[#FCD34D]',
      label: category || 'Moderate Risk',
    };
  }
  if (score <= 70) {
    return {
      stroke: '#C2410C',
      barBg: 'bg-[#EA580C] dark:bg-[#FB923C]',
      textCls: 'text-[#9A3412] dark:text-[#FDBA74]',
      label: category || 'High Risk',
    };
  }
  return {
    stroke: '#991B1B',
    barBg: 'bg-[#991B1B] dark:bg-[#EF4444]',
    textCls: 'text-[#991B1B] dark:text-[#FCA5A5]',
    label: category || 'Critical Risk',
  };
}

function getCheckStatusLabel(status: CheckDisplayStatus): string {
  switch (status) {
    case 'passed':
      return 'Passed';
    case 'warning':
      return 'Warning';
    case 'failed':
      return 'Failed';
    case 'unavailable':
      return 'Not Checked';
    default:
      return 'Info';
  }
}

export const ScanResultCard: React.FC<ScanResultCardProps> = ({ result, onReset, isSignedIn }) => {
  const [copied, setCopied] = useState(false);
  const [expandedCheckId, setExpandedCheckId] = useState<string | null>(null);
  const [showScoreBreakdown, setShowScoreBreakdown] = useState(false);

  const hasScore = result.riskScore !== undefined;
  const numericScore = typeof result.riskScore === 'number' ? result.riskScore : null;
  const scoreVisuals = getScoreVisuals(numericScore, result.riskCategory);

  const fallbackCounts = {
    passedCount: result.checks.filter((c) => c.status === 'passed').length,
    warningCount: result.checks.filter((c) => c.status === 'warning').length,
    failedCount: result.checks.filter((c) => c.status === 'failed').length,
    notCheckedCount:
      result.checks.filter((c) => c.status === 'unavailable').length +
      (result.verificationSummary?.unavailableChecks || 0),
  };

  const counts = result.scoreBreakdown || fallbackCounts;

  const handleCopySummary = () => {
    const scoreLine =
      numericScore !== null
        ? `Risk Score: ${numericScore}/100 (${scoreVisuals.label})`
        : `Risk Score: Unable to Verify`;

    const text = [
      'Linkora Safety Report',
      `Target: ${result.sanitizedInput}`,
      `Assessment: ${result.verdict}`,
      scoreLine,
      '',
      `Overall Security Assessment: ${result.explanation.overallAssessment}`,
      `Why This Result Was Produced: ${result.explanation.whyProduced}`,
      `Recommended Next Action: ${result.explanation.recommendedAction}`,
      `Verification Limitations: ${result.explanation.verificationLimitations}`,
    ].join('\n');

    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2500);
  };

  const getCheckIcon = (status: string) => {
    switch (status) {
      case 'passed':
        return <CheckCircle2 className="w-4 h-4 text-[#166534] dark:text-[#86EFAC] shrink-0" />;
      case 'warning':
        return <AlertTriangle className="w-4 h-4 text-[#92400E] dark:text-[#FCD34D] shrink-0" />;
      case 'failed':
        return <XCircle className="w-4 h-4 text-[#991B1B] dark:text-[#FCA5A5] shrink-0" />;
      case 'unavailable':
        return <HelpCircle className="w-4 h-4 text-[#76543B] dark:text-[#C69A6D] shrink-0" />;
      default:
        return <Info className="w-4 h-4 text-[#6F5A4B] dark:text-[#B8A596] shrink-0" />;
    }
  };

  const getEvidenceLabel = (evidenceType: EvidenceType) => {
    switch (evidenceType) {
      case 'threat_intel':
        return 'Threat Intelligence';
      case 'configuration':
        return 'Security Configuration';
      case 'heuristic':
        return 'Heuristic Observation';
      case 'verification':
        return 'Verification Check';
    }
  };

  const scanTypeLabel =
    result.scanType === 'url'
      ? 'URL Scanner'
      : result.scanType === 'qr'
      ? 'QR Code Scanner'
      : result.scanType === 'email'
      ? 'Email Phishing Checker'
      : 'Website & Domain Inspector';

  // Circular score ring geometry
  const ringRadius = 32;
  const ringCircumference = 2 * Math.PI * ringRadius;
  const ringDashOffset =
    numericScore !== null
      ? ringCircumference * (1 - Math.max(0, Math.min(100, numericScore)) / 100)
      : ringCircumference;

  return (
    <div className="w-full max-w-4xl mx-auto rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17]">
      {/* Header with Target, Verdict & Risk Score */}
      <div className="p-6 sm:p-8 border-b border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511]/60 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1.5 min-w-0">
            <div className="flex items-center gap-2 text-xs text-[#6F5A4B] dark:text-[#B8A596]">
              <span className="font-semibold text-[#76543B] dark:text-[#C69A6D]">{scanTypeLabel}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                {new Date(result.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
              </span>
            </div>
            <h2 className="text-lg sm:text-xl font-mono font-semibold break-all text-[#38291F] dark:text-[#F5EFE4]">
              {result.sanitizedInput}
            </h2>
            <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
              {result.verdictDescription}
            </p>
          </div>

          <div className="shrink-0">
            <VerdictBadge verdict={result.verdict} size="lg" />
          </div>
        </div>

        {/* Weighted 0-100 Risk Score Meter & Check Counts */}
        {hasScore && (
          <div className="p-4 sm:p-5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] grid grid-cols-1 md:grid-cols-12 gap-5 items-center">
            {/* Circular Score Indicator */}
            <div className="md:col-span-5 flex items-center gap-4">
              <div className="relative w-20 h-20 shrink-0 flex items-center justify-center">
                <svg className="w-20 h-20 -rotate-90" viewBox="0 0 80 80" aria-hidden="true">
                  <circle
                    cx="40"
                    cy="40"
                    r={ringRadius}
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="6"
                    className="text-[#E6D8C6] dark:text-[#3D3027]"
                  />
                  {numericScore !== null && (
                    <circle
                      cx="40"
                      cy="40"
                      r={ringRadius}
                      fill="none"
                      stroke={scoreVisuals.stroke}
                      strokeWidth="6"
                      strokeDasharray={ringCircumference}
                      strokeDashoffset={ringDashOffset}
                      strokeLinecap="butt"
                    />
                  )}
                </svg>
                <div className="absolute inset-0 flex flex-col items-center justify-center">
                  <span className={`text-xl font-mono font-bold tabular-nums leading-none ${scoreVisuals.textCls}`}>
                    {numericScore !== null ? numericScore : '—'}
                  </span>
                  <span className="text-[10px] font-mono text-[#6F5A4B] dark:text-[#B8A596] mt-0.5">/ 100</span>
                </div>
              </div>

              <div className="space-y-1 min-w-0">
                <div className="text-[11px] font-bold uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
                  Risk Score
                </div>
                <div className={`text-base font-bold ${scoreVisuals.textCls}`}>
                  {scoreVisuals.label}
                </div>
                {numericScore !== null && (
                  <div className="w-full max-w-[180px] h-1.5 bg-[#E6D8C6] dark:bg-[#3D3027] rounded-[1px] overflow-hidden">
                    <div
                      className={`h-full ${scoreVisuals.barBg}`}
                      style={{ width: `${Math.max(4, numericScore)}%` }}
                    />
                  </div>
                )}
              </div>
            </div>

            {/* 4-Column Check Counts Summary */}
            <div className="md:col-span-7 space-y-3">
              <div className="grid grid-cols-4 gap-2 text-center">
                <div className="p-2 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511]/60">
                  <div className="text-base font-mono font-bold text-[#166534] dark:text-[#86EFAC] tabular-nums">
                    {counts.passedCount}
                  </div>
                  <div className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">Passed</div>
                </div>
                <div className="p-2 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511]/60">
                  <div className="text-base font-mono font-bold text-[#92400E] dark:text-[#FCD34D] tabular-nums">
                    {counts.warningCount}
                  </div>
                  <div className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">Warning</div>
                </div>
                <div className="p-2 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511]/60">
                  <div className="text-base font-mono font-bold text-[#991B1B] dark:text-[#FCA5A5] tabular-nums">
                    {counts.failedCount}
                  </div>
                  <div className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">Failed</div>
                </div>
                <div className="p-2 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511]/60">
                  <div className="text-base font-mono font-bold text-[#76543B] dark:text-[#C69A6D] tabular-nums">
                    {counts.notCheckedCount}
                  </div>
                  <div className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">Not Checked</div>
                </div>
              </div>

              {result.scoreBreakdown && (
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">
                  <span>{result.scoreBreakdown.coverageNote || '0 = lowest observed risk · 100 = critical threat.'}</span>
                  <button
                    type="button"
                    onClick={() => setShowScoreBreakdown((prev) => !prev)}
                    className="font-semibold text-[#76543B] dark:text-[#C69A6D] hover:underline inline-flex items-center gap-1 cursor-pointer whitespace-nowrap"
                  >
                    <span>{showScoreBreakdown ? 'Hide score evidence' : 'View score evidence'}</span>
                    {showScoreBreakdown ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                  </button>
                </div>
              )}
            </div>

            {/* Expandable Score Evidence Breakdown */}
            {showScoreBreakdown && result.scoreBreakdown && (
              <div className="md:col-span-12 pt-3 border-t border-[#E6D8C6] dark:border-[#3D3027] space-y-2.5">
                <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                  {result.scoreBreakdown.formulaNote}
                </p>
                {result.scoreBreakdown.evidence.length === 0 ? (
                  <p className="text-xs font-medium text-[#166534] dark:text-[#86EFAC]">
                    No risk points were added by completed checks.
                  </p>
                ) : (
                  <div className="divide-y divide-[#E6D8C6]/60 dark:divide-[#3D3027]/60 border border-[#E6D8C6] dark:border-[#3D3027] rounded-[2px]">
                    {result.scoreBreakdown.evidence.map((item) => (
                      <div
                        key={item.id}
                        className="p-2.5 px-3 bg-[#F5EFE4]/30 dark:bg-[#1C1511]/40 flex items-start justify-between gap-3 text-xs"
                      >
                        <div>
                          <div className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">{item.label}</div>
                          <div className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">{item.reason}</div>
                        </div>
                        <span className="font-mono font-bold text-[#92400E] dark:text-[#FCD34D] shrink-0 tabular-nums">
                          +{item.points}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Assessment Body */}
      <div className="p-6 sm:p-8 space-y-6">
        {/* 1. Overall Security Assessment */}
        <div className="space-y-2">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[#76543B] dark:text-[#C69A6D]">
            <Shield className="w-4 h-4" />
            <span>Overall Security Assessment</span>
          </div>
          <p className="text-base leading-relaxed font-medium text-[#38291F] dark:text-[#F5EFE4]">
            {result.explanation.overallAssessment}
          </p>
        </div>

        {/* 2. Why This Result Was Produced + 3. Recommended Next Action */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="p-5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/60 dark:bg-[#1C1511]/60 space-y-2">
            <div className="text-xs font-bold uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
              Why This Result Was Produced
            </div>
            <p className="text-sm leading-relaxed text-[#38291F] dark:text-[#F5EFE4]">
              {result.explanation.whyProduced}
            </p>
          </div>

          <div className="p-5 rounded-[2px] border border-[#C69A6D] dark:border-[#76543B] bg-[#F5EFE4] dark:bg-[#1C1511] space-y-2">
            <div className="text-xs font-bold uppercase tracking-wider text-[#76543B] dark:text-[#C69A6D]">
              Recommended Next Action
            </div>
            <p className="text-sm leading-relaxed font-semibold text-[#38291F] dark:text-[#F5EFE4]">
              {result.explanation.recommendedAction}
            </p>
          </div>
        </div>

        {/* Detailed Website Security Analysis (shown ONLY for Domain, URL, or URL-based QR scans — NEVER Email) */}
        {result.websiteSecurity && result.scanType !== 'email' && (
          <WebsiteSecurityReport analysis={result.websiteSecurity} />
        )}

        {/* 4. Individual Security Checks with Expandable Explanations */}
        <div className="pt-4 border-t border-[#E6D8C6] dark:border-[#3D3027] space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-bold uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
              Detailed Security Checks ({result.checks.length})
            </div>
            <div className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
              Click any check to view detailed guidance
            </div>
          </div>

          <div className="divide-y divide-[#E6D8C6] dark:divide-[#3D3027] border border-[#E6D8C6] dark:border-[#3D3027] rounded-[2px]">
            {result.checks.map((check) => {
              const isExpanded = expandedCheckId === check.id;
              const statusLabel = getCheckStatusLabel(check.status);

              return (
                <div key={check.id} className="bg-[#FFFCF6] dark:bg-[#261D17]">
                  <button
                    type="button"
                    onClick={() => setExpandedCheckId(isExpanded ? null : check.id)}
                    aria-expanded={isExpanded}
                    className="w-full p-4 flex items-start gap-3 text-left hover:bg-[#F5EFE4]/40 dark:hover:bg-[#1C1511]/40 transition-colors cursor-pointer"
                  >
                    <div className="mt-0.5">{getCheckIcon(check.status)}</div>
                    <div className="space-y-1 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-sm font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                          {check.title}
                        </span>
                        <div className="flex items-center gap-2 text-[11px]">
                          <span className="font-semibold text-[#6F5A4B] dark:text-[#B8A596]">
                            {statusLabel}
                          </span>
                          <span aria-hidden="true" className="text-[#E6D8C6] dark:text-[#3D3027]">·</span>
                          <span className="font-medium text-[#76543B] dark:text-[#C69A6D]">
                            {getEvidenceLabel(check.evidenceType)}
                          </span>
                          {isExpanded ? (
                            <ChevronUp className="w-3.5 h-3.5 text-[#6F5A4B] dark:text-[#B8A596]" />
                          ) : (
                            <ChevronDown className="w-3.5 h-3.5 text-[#6F5A4B] dark:text-[#B8A596]" />
                          )}
                        </div>
                      </div>
                      <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596] leading-relaxed">
                        {check.summary}
                      </p>
                    </div>
                  </button>

                  {isExpanded && (
                    <div className="px-4 pb-4 pl-11 space-y-1.5 text-xs text-[#6F5A4B] dark:text-[#B8A596] bg-[#F5EFE4]/30 dark:bg-[#1C1511]/40 border-t border-[#E6D8C6]/60 dark:border-[#3D3027]/60 pt-2.5">
                      <div>
                        <span className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">Category: </span>
                        {getEvidenceLabel(check.evidenceType)}
                      </div>
                      {check.whyItMatters && (
                        <div>
                          <span className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">Why it matters: </span>
                          {check.whyItMatters}
                        </div>
                      )}
                      {check.recommendation && (
                        <div>
                          <span className="font-semibold text-[#76543B] dark:text-[#C69A6D]">Recommendation: </span>
                          {check.recommendation}
                        </div>
                      )}
                      {!check.whyItMatters && !check.recommendation && (
                        <div>
                          This automated check helps evaluate observable domain, protocol, or behavioral security signals.
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        {/* 5. Verification Limitations */}
        <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511]/40 space-y-1.5">
          <div className="text-xs font-bold uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
            Verification Limitations & Scope
          </div>
          <p className="text-xs leading-relaxed text-[#6F5A4B] dark:text-[#B8A596]">
            {result.explanation.verificationLimitations}
          </p>
        </div>

        {isSignedIn && result.savedToDatabase === false && (
          <div className="p-3 rounded-[2px] border border-[#C69A6D] bg-[#FFFBEB] dark:bg-[#422006]/40 text-xs text-[#92400E] dark:text-[#FCD34D]">
            Note: This scan completed normally, but could not be saved to your Scan History right now.
          </div>
        )}
      </div>

      {/* Footer Actions */}
      <div className="p-5 sm:px-8 border-t border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511]/50 flex flex-wrap items-center justify-between gap-3">
        <button
          type="button"
          onClick={onReset}
          className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] transition-colors cursor-pointer"
        >
          <RotateCcw className="w-3.5 h-3.5" />
          <span>Check Another Item</span>
        </button>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={handleCopySummary}
            className="inline-flex items-center gap-1.5 px-3.5 py-2.5 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] transition-colors cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-[#166534]" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? 'Copied' : 'Copy Summary'}</span>
          </button>

          <button
            type="button"
            onClick={() => generatePdfReport(result)}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] dark:hover:bg-[#D9B48F] transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download PDF Report</span>
          </button>
        </div>
      </div>
    </div>
  );
};
