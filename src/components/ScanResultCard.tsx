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
} from 'lucide-react';
import { VerdictBadge } from './VerdictBadge.tsx';
import { generatePdfReport } from '../utils/pdfGenerator.ts';
import type { ScanResultPayload, EvidenceType } from '../../server/types/index.ts';

interface ScanResultCardProps {
  result: ScanResultPayload;
  onReset: () => void;
  isSignedIn?: boolean;
}

export const ScanResultCard: React.FC<ScanResultCardProps> = ({ result, onReset, isSignedIn }) => {
  const [copied, setCopied] = useState(false);

  const handleCopySummary = () => {
    const text = [
      'Linkora Safety Report',
      `Target: ${result.sanitizedInput}`,
      `Assessment: ${result.verdict}`,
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

  return (
    <div className="w-full max-w-4xl mx-auto rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17]">
      {/* Header with Target & Verdict */}
      <div className="p-6 sm:p-8 border-b border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511]/60">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1.5 min-w-0">
            <div className="flex items-center gap-2 text-xs text-[#6F5A4B] dark:text-[#B8A596]">
              <span className="font-semibold text-[#76543B] dark:text-[#C69A6D]">{scanTypeLabel}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">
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
      </div>

      {/* 5 Required Consumer Assessment Elements */}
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

        {/* 4. Main Findings (Distinguishing Threat Intelligence vs Heuristic Observations) */}
        <div className="pt-4 border-t border-[#E6D8C6] dark:border-[#3D3027] space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-bold uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
              Main Findings ({result.checks.length})
            </div>
            <div className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
              Confirmed threat intelligence is separated from structural observations
            </div>
          </div>

          <div className="divide-y divide-[#E6D8C6] dark:divide-[#3D3027] border border-[#E6D8C6] dark:border-[#3D3027] rounded-[2px]">
            {result.checks.map((check) => (
              <div
                key={check.id}
                className="p-4 bg-[#FFFCF6] dark:bg-[#261D17] flex items-start gap-3"
              >
                <div className="mt-0.5">{getCheckIcon(check.status)}</div>
                <div className="space-y-1 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                      {check.title}
                    </span>
                    <span className="text-[11px] font-medium text-[#76543B] dark:text-[#C69A6D]">
                      {getEvidenceLabel(check.evidenceType)}
                    </span>
                  </div>
                  <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596] leading-relaxed">
                    {check.summary}
                  </p>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* 5. Verification Limitations */}
        <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511]/40 space-y-1.5">
          <div className="text-xs font-bold uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
            Verification Limitations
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
