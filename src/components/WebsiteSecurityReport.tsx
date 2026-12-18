import React, { useState } from 'react';
import {
  Lock,
  Unlock,
  ShieldCheck,
  ChevronDown,
  ChevronUp,
  Cookie,
  Globe,
  Database,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  HelpCircle,
  Wrench,
} from 'lucide-react';
import type {
  CheckDisplayStatus,
  HeaderAnalysisStatus,
  WebsiteSecurityAnalysis,
} from '../../server/types/index.ts';

interface WebsiteSecurityReportProps {
  analysis: WebsiteSecurityAnalysis;
}

function getHeaderStatusBadge(status: HeaderAnalysisStatus) {
  switch (status) {
    case 'detected':
      return {
        label: 'Detected',
        cls: 'text-[#166534] dark:text-[#86EFAC] border-[#16A34A]/40 bg-[#F0FDF4] dark:bg-[#14532D]/30',
      };
    case 'misconfigured':
      return {
        label: 'Misconfigured',
        cls: 'text-[#92400E] dark:text-[#FCD34D] border-[#D97706]/40 bg-[#FFFBEB] dark:bg-[#451A03]/30',
      };
    case 'missing':
      return {
        label: 'Missing',
        cls: 'text-[#92400E] dark:text-[#FCD34D] border-[#D97706]/30 bg-[#FFFBEB]/60 dark:bg-[#451A03]/20',
      };
    default:
      return {
        label: 'Not Checked',
        cls: 'text-[#76543B] dark:text-[#C69A6D] border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/60 dark:bg-[#1C1511]',
      };
  }
}

function getStatusIcon(status: CheckDisplayStatus | 'clean' | 'malicious' | 'suspicious' | 'not_checked') {
  switch (status) {
    case 'passed':
    case 'clean':
      return <CheckCircle2 className="w-4 h-4 text-[#166534] dark:text-[#86EFAC] shrink-0" />;
    case 'warning':
    case 'suspicious':
      return <AlertTriangle className="w-4 h-4 text-[#92400E] dark:text-[#FCD34D] shrink-0" />;
    case 'failed':
    case 'malicious':
      return <XCircle className="w-4 h-4 text-[#991B1B] dark:text-[#FCA5A5] shrink-0" />;
    default:
      return <HelpCircle className="w-4 h-4 text-[#76543B] dark:text-[#C69A6D] shrink-0" />;
  }
}

export const WebsiteSecurityReport: React.FC<WebsiteSecurityReportProps> = ({ analysis }) => {
  const [expandedHeader, setExpandedHeader] = useState<string | null>(null);

  const { tlsHttps, headers, cookies, mixedContent, dnsSignals, threatIntel, recommendations } = analysis;

  const detectedCount = headers.filter((h) => h.status === 'detected').length;
  const missingCount = headers.filter((h) => h.status === 'missing').length;
  const misconfiguredCount = headers.filter((h) => h.status === 'misconfigured').length;

  return (
    <div className="space-y-6 pt-2 border-t border-[#E6D8C6] dark:border-[#3D3027]">
      {/* Section Heading */}
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-bold uppercase tracking-wider text-[#76543B] dark:text-[#C69A6D]">
          Website Security Analysis
        </h3>
        <span className="text-xs font-mono text-[#6F5A4B] dark:text-[#B8A596] tabular-nums">
          {analysis.targetHost}
          {analysis.httpStatusCode ? ` · HTTP ${analysis.httpStatusCode}` : ''}
        </span>
      </div>

      {/* 1. HTTPS / TLS & Mixed Content Summary Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* HTTPS & TLS Card */}
        <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511]/60 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[#38291F] dark:text-[#F5EFE4]">
              {tlsHttps.connectionSecure ? (
                <Lock className="w-4 h-4 text-[#166534] dark:text-[#86EFAC]" />
              ) : (
                <Unlock className="w-4 h-4 text-[#92400E] dark:text-[#FCD34D]" />
              )}
              <span>HTTPS & TLS Encryption</span>
            </div>
            <span className="text-xs font-semibold px-2 py-0.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4]">
              {tlsHttps.status === 'passed'
                ? 'Passed'
                : tlsHttps.status === 'warning'
                ? 'Warning'
                : tlsHttps.status === 'failed'
                ? 'Failed'
                : 'Not Checked'}
            </span>
          </div>

          <p className="text-xs leading-relaxed text-[#6F5A4B] dark:text-[#B8A596]">
            {tlsHttps.summary}
          </p>

          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 pt-2 border-t border-[#E6D8C6] dark:border-[#3D3027] text-xs">
            <div>
              <dt className="text-[#6F5A4B] dark:text-[#B8A596]">HTTPS Used</dt>
              <dd className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                {tlsHttps.httpsUsed ? 'Yes' : 'No'}
              </dd>
            </div>
            <div>
              <dt className="text-[#6F5A4B] dark:text-[#B8A596]">Certificate Valid</dt>
              <dd className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                {tlsHttps.tlsValid ? 'Trusted & Valid' : tlsHttps.httpsUsed ? 'Invalid / Unverified' : 'Not Applicable'}
              </dd>
            </div>
            {tlsHttps.issuer && (
              <div>
                <dt className="text-[#6F5A4B] dark:text-[#B8A596]">Issuer</dt>
                <dd className="font-semibold text-[#38291F] dark:text-[#F5EFE4] truncate" title={tlsHttps.issuer}>
                  {tlsHttps.issuer}
                </dd>
              </div>
            )}
            {tlsHttps.daysRemaining !== undefined && (
              <div>
                <dt className="text-[#6F5A4B] dark:text-[#B8A596]">Expires In</dt>
                <dd className="font-mono font-semibold text-[#38291F] dark:text-[#F5EFE4] tabular-nums">
                  {tlsHttps.daysRemaining > 0 ? `${tlsHttps.daysRemaining} days` : 'Expired'}
                </dd>
              </div>
            )}
            <div className="col-span-2">
              <dt className="text-[#6F5A4B] dark:text-[#B8A596]">HTTP Redirects to HTTPS</dt>
              <dd className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                {tlsHttps.httpRedirectsToHttps === 'yes'
                  ? 'Yes — plain HTTP upgrades automatically to HTTPS'
                  : tlsHttps.httpRedirectsToHttps === 'no'
                  ? 'No — plain HTTP did not redirect to HTTPS'
                  : 'Not checked'}
              </dd>
            </div>
          </dl>
        </div>

        {/* DNS, Redirects & Mixed Content Card */}
        <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511]/60 space-y-3">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[#38291F] dark:text-[#F5EFE4]">
            <Globe className="w-4 h-4 text-[#76543B] dark:text-[#C69A6D]" />
            <span>DNS, Redirects & Page Signals</span>
          </div>

          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
            <div>
              <dt className="text-[#6F5A4B] dark:text-[#B8A596]">Public DNS IPs</dt>
              <dd className="font-mono font-semibold text-[#38291F] dark:text-[#F5EFE4] tabular-nums">
                {dnsSignals.resolvedIpCount > 0
                  ? `${dnsSignals.resolvedIpCount} (${dnsSignals.primaryIp || 'Active'})`
                  : 'None resolved'}
              </dd>
            </div>
            <div>
              <dt className="text-[#6F5A4B] dark:text-[#B8A596]">Domain Age</dt>
              <dd className="font-mono font-semibold text-[#38291F] dark:text-[#F5EFE4] tabular-nums">
                {dnsSignals.domainAgeDays !== undefined
                  ? dnsSignals.domainAgeDays >= 365
                    ? `${Math.floor(dnsSignals.domainAgeDays / 365)} yr (${dnsSignals.domainAgeDays}d)`
                    : `${dnsSignals.domainAgeDays} days`
                  : 'Not checked'}
              </dd>
            </div>
            <div>
              <dt className="text-[#6F5A4B] dark:text-[#B8A596]">SPF / DMARC Policy</dt>
              <dd className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                {[dnsSignals.hasSpfRecord ? 'SPF' : null, dnsSignals.hasDmarcRecord ? 'DMARC' : null].filter(Boolean).join(' · ') ||
                  'Not published'}
              </dd>
            </div>
            <div>
              <dt className="text-[#6F5A4B] dark:text-[#B8A596]">Redirects Observed</dt>
              <dd className="font-mono font-semibold text-[#38291F] dark:text-[#F5EFE4] tabular-nums">
                {dnsSignals.redirectCount}
                {dnsSignals.crossDomainRedirect ? ' (Cross-domain)' : ''}
              </dd>
            </div>
            <div className="col-span-2 pt-2 border-t border-[#E6D8C6] dark:border-[#3D3027]">
              <dt className="text-[#6F5A4B] dark:text-[#B8A596]">Mixed HTTP / HTTPS Indicators</dt>
              <dd className="text-xs text-[#38291F] dark:text-[#F5EFE4] mt-0.5 leading-relaxed">
                {mixedContent.summary}
              </dd>
            </div>
          </dl>
        </div>
      </div>

      {/* 2. HTTP Security Headers Inspection (All 7 Headers with Expandable Purpose/Fix) */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
            <ShieldCheck className="w-4 h-4 text-[#76543B] dark:text-[#C69A6D]" />
            <span>HTTP Security Headers ({headers.length})</span>
          </div>
          <div className="text-xs text-[#6F5A4B] dark:text-[#B8A596] tabular-nums">
            {analysis.httpResponseObserved
              ? `${detectedCount} detected · ${missingCount} missing · ${misconfiguredCount} misconfigured`
              : 'Response headers unavailable'}
          </div>
        </div>

        <div className="divide-y divide-[#E6D8C6] dark:divide-[#3D3027] border border-[#E6D8C6] dark:border-[#3D3027] rounded-[2px]">
          {headers.map((header) => {
            const isOpen = expandedHeader === header.headerName;
            const badge = getHeaderStatusBadge(header.status);

            return (
              <div key={header.headerName} className="bg-[#FFFCF6] dark:bg-[#261D17]">
                <button
                  type="button"
                  onClick={() => setExpandedHeader(isOpen ? null : header.headerName)}
                  aria-expanded={isOpen}
                  className="w-full p-3.5 sm:px-4 flex items-center justify-between gap-3 text-left hover:bg-[#F5EFE4]/50 dark:hover:bg-[#1C1511]/60 transition-colors cursor-pointer"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    {getStatusIcon(header.checkStatus)}
                    <div className="min-w-0">
                      <div className="text-xs sm:text-sm font-mono font-semibold text-[#38291F] dark:text-[#F5EFE4] truncate">
                        {header.headerName}
                      </div>
                      {header.issueDetail && (
                        <div className="text-[11px] text-[#92400E] dark:text-[#FCD34D] mt-0.5">
                          {header.issueDetail}
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-2.5 shrink-0">
                    <span
                      className={`px-2 py-0.5 text-[11px] font-semibold rounded-[2px] border whitespace-nowrap ${badge.cls}`}
                    >
                      {badge.label}
                    </span>
                    {isOpen ? (
                      <ChevronUp className="w-4 h-4 text-[#6F5A4B] dark:text-[#B8A596]" />
                    ) : (
                      <ChevronDown className="w-4 h-4 text-[#6F5A4B] dark:text-[#B8A596]" />
                    )}
                  </div>
                </button>

                {isOpen && (
                  <div className="px-4 pb-4 pt-1 border-t border-[#E6D8C6]/60 dark:border-[#3D3027]/60 bg-[#F5EFE4]/30 dark:bg-[#1C1511]/40 text-xs space-y-2">
                    <div>
                      <span className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">Purpose: </span>
                      <span className="text-[#6F5A4B] dark:text-[#B8A596]">{header.purpose}</span>
                    </div>
                    <div>
                      <span className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">Why it matters: </span>
                      <span className="text-[#6F5A4B] dark:text-[#B8A596]">{header.whyItMatters}</span>
                    </div>
                    {header.observedValue && (
                      <div className="font-mono text-[11px] p-2 rounded-[2px] bg-[#FFFCF6] dark:bg-[#261D17] border border-[#E6D8C6] dark:border-[#3D3027] text-[#38291F] dark:text-[#F5EFE4] break-all">
                        Observed: {header.observedValue}
                      </div>
                    )}
                    {header.recommendation && (
                      <div className="p-2.5 rounded-[2px] border border-[#C69A6D]/60 dark:border-[#76543B] bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4]">
                        <span className="font-semibold text-[#76543B] dark:text-[#C69A6D]">Recommended correction: </span>
                        {header.recommendation}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* 3. Cookie Security Inspection (Observable Set-Cookie Headers Only) */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
            <Cookie className="w-4 h-4 text-[#76543B] dark:text-[#C69A6D]" />
            <span>Observable Cookie Security</span>
          </div>
          <span className="text-xs text-[#6F5A4B] dark:text-[#B8A596] tabular-nums">
            {!cookies.inspected
              ? 'Not checked'
              : cookies.cookieCount === 0
              ? 'No Set-Cookie headers observed'
              : `${cookies.cookieCount} cookie(s) observed in response`}
          </span>
        </div>

        <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511]/40 space-y-3">
          {!cookies.inspected ? (
            <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
              HTTP response headers were not retrieved, so observable cookies could not be checked.
            </p>
          ) : cookies.cookieCount === 0 ? (
            <p className="text-xs text-[#38291F] dark:text-[#F5EFE4]">
              No <span className="font-mono">Set-Cookie</span> headers were returned in the inspected public HTTP response.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#E6D8C6] dark:border-[#3D3027] text-[#6F5A4B] dark:text-[#B8A596]">
                    <th className="py-2 pr-3 font-semibold">Cookie Name</th>
                    <th className="py-2 px-2 font-semibold">Secure</th>
                    <th className="py-2 px-2 font-semibold">HttpOnly</th>
                    <th className="py-2 px-2 font-semibold">SameSite</th>
                    <th className="py-2 pl-2 font-semibold">Missing / Issues</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E6D8C6]/60 dark:divide-[#3D3027]/60">
                  {cookies.cookies.map((ck, idx) => (
                    <tr key={`${ck.name}-${idx}`}>
                      <td className="py-2.5 pr-3 font-mono font-semibold text-[#38291F] dark:text-[#F5EFE4] align-top">
                        <div>{ck.name}</div>
                        {(ck.domain || ck.path) && (
                          <div className="text-[11px] font-normal text-[#6F5A4B] dark:text-[#B8A596]">
                            {[ck.domain ? `Domain=${ck.domain}` : null, ck.path ? `Path=${ck.path}` : null]
                              .filter(Boolean)
                              .join(' · ')}
                          </div>
                        )}
                      </td>
                      <td className="py-2.5 px-2 align-top font-semibold">
                        {ck.secure ? (
                          <span className="text-[#166534] dark:text-[#86EFAC]">Yes</span>
                        ) : (
                          <span className="text-[#92400E] dark:text-[#FCD34D]">Missing</span>
                        )}
                      </td>
                      <td className="py-2.5 px-2 align-top font-semibold">
                        {ck.httpOnly ? (
                          <span className="text-[#166534] dark:text-[#86EFAC]">Yes</span>
                        ) : (
                          <span className="text-[#92400E] dark:text-[#FCD34D]">Missing</span>
                        )}
                      </td>
                      <td className="py-2.5 px-2 align-top font-mono">
                        {ck.sameSite}
                      </td>
                      <td className="py-2.5 pl-2 align-top text-[#6F5A4B] dark:text-[#B8A596]">
                        {ck.issues.length > 0 ? ck.issues.join(' ') : 'All key attributes present.'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <p className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596] pt-2 border-t border-[#E6D8C6]/60 dark:border-[#3D3027]/60">
            {cookies.scopeNote}
          </p>
        </div>
      </div>

      {/* 4. Threat-Intelligence Results */}
      {threatIntel.length > 0 && (
        <div className="space-y-3">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
            <Database className="w-4 h-4 text-[#76543B] dark:text-[#C69A6D]" />
            <span>Threat-Intelligence Verification</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {threatIntel.map((ti, idx) => (
              <div
                key={`${ti.name}-${idx}`}
                className="p-3 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] flex items-start gap-2.5"
              >
                <div className="mt-0.5">{getStatusIcon(ti.status)}</div>
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4] flex items-center gap-2">
                    <span>{ti.name}</span>
                    <span className="text-[11px] font-normal text-[#6F5A4B] dark:text-[#B8A596]">
                      ·{' '}
                      {ti.status === 'malicious'
                        ? 'Flagged'
                        : ti.status === 'suspicious'
                        ? 'Warning'
                        : ti.status === 'clean'
                        ? 'No threats found'
                        : 'Not Checked'}
                    </span>
                  </div>
                  <p className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596] mt-0.5">{ti.summary}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 5. Recommended Security Improvements */}
      {recommendations.length > 0 && (
        <div className="p-4 rounded-[2px] border border-[#C69A6D] dark:border-[#76543B] bg-[#F5EFE4]/60 dark:bg-[#1C1511]/60 space-y-2.5">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[#76543B] dark:text-[#C69A6D]">
            <Wrench className="w-4 h-4" />
            <span>Recommended Security Improvements</span>
          </div>
          <ul className="space-y-1.5 text-xs text-[#38291F] dark:text-[#F5EFE4] list-disc pl-5">
            {recommendations.map((rec, idx) => (
              <li key={idx} className="leading-relaxed">
                {rec}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
};
