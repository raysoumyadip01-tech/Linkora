import React, { useState, useEffect, useCallback } from 'react';
import {
  History,
  Search,
  Trash2,
  Download,
  ExternalLink,
  AlertCircle,
  Loader2,
  LogIn,
  RefreshCw,
} from 'lucide-react';
import { VerdictBadge } from './VerdictBadge.tsx';
import { generatePdfReport } from '../utils/pdfGenerator.ts';
import type {
  ScanHistoryItem,
  ScanResultPayload,
  ScanType,
  UserProfile,
  VerdictType,
} from '../../server/types/index.ts';

interface HistoryPageProps {
  user: UserProfile | null;
  onOpenAuth: () => void;
  onSelectScan: (scan: ScanResultPayload) => void;
  onNavigateHome: () => void;
}

const SCAN_TYPE_LABELS: Record<ScanType, string> = {
  url: 'URL Scanner',
  qr: 'QR Code Scanner',
  email: 'Email Phishing Checker',
  domain: 'Website & Domain Inspector',
};

export const HistoryPage: React.FC<HistoryPageProps> = ({
  user,
  onOpenAuth,
  onSelectScan,
  onNavigateHome,
}) => {
  const [items, setItems] = useState<ScanHistoryItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<ScanType | 'all'>('all');
  const [verdictFilter, setVerdictFilter] = useState<VerdictType | 'all'>('all');

  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [clearingAll, setClearingAll] = useState(false);

  const loadHistory = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setError(null);

    try {
      const params = new URLSearchParams();
      if (searchQuery.trim()) params.set('search', searchQuery.trim());
      if (typeFilter !== 'all') params.set('scanType', typeFilter);
      if (verdictFilter !== 'all') params.set('verdict', verdictFilter);

      const resp = await fetch(`/api/scan/history?${params.toString()}`);
      const data = await resp.json();

      if (!resp.ok) {
        throw new Error(data.error || 'Could not load your scan history right now.');
      }

      setItems(Array.isArray(data.history) ? data.history : []);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Could not load your scan history right now.');
    } finally {
      setLoading(false);
    }
  }, [user, searchQuery, typeFilter, verdictFilter]);

  useEffect(() => {
    if (!user) {
      setItems([]);
      return;
    }
    const timer = setTimeout(() => {
      loadHistory();
    }, 180);
    return () => clearTimeout(timer);
  }, [user, loadHistory]);

  const handleDeleteOne = async (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    setDeletingId(id);
    setError(null);
    try {
      const resp = await fetch(`/api/scan/${encodeURIComponent(id)}`, { method: 'DELETE' });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(data.error || 'Could not delete this scan record.');
      }
      setItems((prev) => prev.filter((item) => item.id !== id));
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Could not delete this scan record.');
    } finally {
      setDeletingId(null);
    }
  };

  const handleClearAll = async () => {
    setClearingAll(true);
    setError(null);
    try {
      const resp = await fetch('/api/scan/history', { method: 'DELETE' });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        throw new Error(data.error || 'Could not clear your scan history right now.');
      }
      setItems([]);
      setConfirmClearOpen(false);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Could not clear your scan history right now.');
    } finally {
      setClearingAll(false);
    }
  };

  if (!user) {
    return (
      <div className="max-w-xl mx-auto rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] shadow-[0_2px_10px_rgba(56,41,31,0.04)] p-8 text-center space-y-5">
        <div className="w-12 h-12 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4] dark:bg-[#1C1511] flex items-center justify-center mx-auto text-[#76543B] dark:text-[#C69A6D]">
          <History className="w-6 h-6" />
        </div>
        <div className="space-y-1.5">
          <h1 className="text-2xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
            Scan History
          </h1>
          <p className="text-sm text-[#6F5A4B] dark:text-[#B8A596]">
            Sign in to save your security checks and revisit past scan reports at any time.
          </p>
        </div>
        <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
          <button
            type="button"
            onClick={onOpenAuth}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] dark:hover:bg-[#D9B48F] transition-colors cursor-pointer"
          >
            <LogIn className="w-3.5 h-3.5" />
            <span>Sign In or Create Account</span>
          </button>
          <button
            type="button"
            onClick={onNavigateHome}
            className="px-4 py-2.5 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] transition-colors cursor-pointer"
          >
            Back to Home
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl sm:text-3xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
            Scan History
          </h1>
          <p className="text-sm text-[#6F5A4B] dark:text-[#B8A596]">
            Your saved security checks and verification reports.
          </p>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={loadHistory}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] transition-colors cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>

          {items.length > 0 && !confirmClearOpen && (
            <button
              type="button"
              onClick={() => setConfirmClearOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-[#991B1B] dark:text-[#FCA5A5] hover:border-[#991B1B] transition-colors cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clear History</span>
            </button>
          )}
        </div>
      </div>

      {/* Explicit Clear History Confirmation */}
      {confirmClearOpen && (
        <div className="p-4 rounded-[2px] border border-[#DC2626] dark:border-[#991B1B] bg-[#FEF2F2] dark:bg-[#451A1A] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="text-xs text-[#991B1B] dark:text-[#FCA5A5] font-medium">
            Permanently delete all saved scan records from your account? This action cannot be undone.
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setConfirmClearOpen(false)}
              disabled={clearingAll}
              className="px-3 py-1.5 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4] cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleClearAll}
              disabled={clearingAll}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-[2px] bg-[#991B1B] text-white hover:bg-[#7F1D1D] disabled:opacity-50 cursor-pointer"
            >
              {clearingAll && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              <span>Confirm Clear</span>
            </button>
          </div>
        </div>
      )}

      {/* Search & Filter Controls */}
      <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] grid grid-cols-1 md:grid-cols-12 gap-3">
        <div className="md:col-span-6 relative flex items-center">
          <Search className="w-4 h-4 text-[#6F5A4B] dark:text-[#B8A596] absolute left-3 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by link, domain, or summary..."
            aria-label="Search scan history"
            className="w-full pl-9 pr-3 py-2 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] placeholder:text-[#6F5A4B]/60 focus:outline-none focus:border-[#76543B]"
          />
        </div>

        <div className="md:col-span-3">
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value as ScanType | 'all')}
            aria-label="Filter by scanner type"
            className="w-full px-3 py-2 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] focus:outline-none focus:border-[#76543B]"
          >
            <option value="all">All Scan Types</option>
            <option value="url">URL Scanner</option>
            <option value="qr">QR Code Scanner</option>
            <option value="email">Email Checker</option>
            <option value="domain">Website & Domain</option>
          </select>
        </div>

        <div className="md:col-span-3">
          <select
            value={verdictFilter}
            onChange={(e) => setVerdictFilter(e.target.value as VerdictType | 'all')}
            aria-label="Filter by verdict"
            className="w-full px-3 py-2 text-xs rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] focus:outline-none focus:border-[#76543B]"
          >
            <option value="all">All Verdicts</option>
            <option value="MALICIOUS">MALICIOUS</option>
            <option value="SUSPICIOUS">SUSPICIOUS</option>
            <option value="LIKELY SAFE">LIKELY SAFE</option>
            <option value="UNABLE TO VERIFY">UNABLE TO VERIFY</option>
          </select>
        </div>
      </div>

      {error && (
        <div className="p-3.5 rounded-[2px] bg-[#FEF2F2] dark:bg-[#451A1A] border border-[#DC2626] dark:border-[#991B1B] text-[#991B1B] dark:text-[#FCA5A5] text-xs flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Results List */}
      {loading ? (
        <div className="p-12 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-center space-y-2.5">
          <Loader2 className="w-6 h-6 animate-spin mx-auto text-[#76543B] dark:text-[#C69A6D]" />
          <div className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">Loading your scan history...</div>
        </div>
      ) : items.length === 0 ? (
        <div className="p-12 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-center space-y-3">
          <History className="w-10 h-10 text-[#C69A6D] mx-auto stroke-[1.5]" />
          <div className="space-y-1">
            <h2 className="text-base font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
              {searchQuery || typeFilter !== 'all' || verdictFilter !== 'all'
                ? 'No matching scans found'
                : 'No saved scans yet'}
            </h2>
            <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
              {searchQuery || typeFilter !== 'all' || verdictFilter !== 'all'
                ? 'Try clearing your search or changing filters.'
                : 'Run any scan from Home and it will be saved here automatically.'}
            </p>
          </div>
          {!searchQuery && typeFilter === 'all' && verdictFilter === 'all' && (
            <button
              type="button"
              onClick={onNavigateHome}
              className="px-4 py-2 text-xs font-semibold rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] cursor-pointer"
            >
              Go to Scanners
            </button>
          )}
        </div>
      ) : (
        <div className="space-y-3">
          {items.map((item) => (
            <div
              key={item.id}
              onClick={() => {
                if (item.details) {
                  onSelectScan(item.details);
                }
              }}
              className={`p-5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] transition-colors space-y-3 ${
                item.details ? 'hover:border-[#76543B] dark:hover:border-[#C69A6D] cursor-pointer' : ''
              }`}
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                  <span className="font-semibold text-[#76543B] dark:text-[#C69A6D]">
                    {SCAN_TYPE_LABELS[item.scanType] || item.scanType}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">
                    {new Date(item.createdAt).toLocaleString([], {
                      year: 'numeric',
                      month: 'short',
                      day: 'numeric',
                      hour: '2-digit',
                      minute: '2-digit',
                    })}
                  </span>
                  {typeof item.riskScore === 'number' && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono font-semibold text-[#38291F] dark:text-[#F5EFE4] tabular-nums">
                        Score {item.riskScore}/100 ({item.riskCategory || 'Evaluated'})
                      </span>
                    </>
                  )}
                </div>

                <VerdictBadge verdict={item.verdict} size="sm" />
              </div>

              <div className="space-y-1">
                <div className="text-sm font-mono font-semibold text-[#38291F] dark:text-[#F5EFE4] break-all">
                  {item.sanitizedInput}
                </div>
                {item.evidenceSummary && (
                  <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596] leading-relaxed">
                    {item.evidenceSummary}
                  </p>
                )}
              </div>

              {item.findingsHighlight && item.findingsHighlight.length > 0 && (
                <div className="text-xs text-[#6F5A4B] dark:text-[#B8A596] pt-1">
                  <span className="font-semibold text-[#38291F] dark:text-[#F5EFE4]">Key findings: </span>
                  {item.findingsHighlight.join(' · ')}
                </div>
              )}

              <div className="pt-2 border-t border-[#E6D8C6]/70 dark:border-[#3D3027] flex flex-wrap items-center justify-between gap-2">
                {item.details ? (
                  <span className="inline-flex items-center gap-1 text-xs font-semibold text-[#76543B] dark:text-[#C69A6D]">
                    <ExternalLink className="w-3.5 h-3.5" />
                    <span>Open Full Report</span>
                  </span>
                ) : (
                  <span className="text-xs text-[#6F5A4B]">Summary record</span>
                )}

                <div className="flex items-center gap-2">
                  {item.details && (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        generatePdfReport(item.details!);
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>PDF</span>
                    </button>
                  )}

                  <button
                    type="button"
                    disabled={deletingId === item.id}
                    onClick={(e) => handleDeleteOne(item.id, e)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#991B1B] hover:border-[#991B1B] dark:hover:text-[#FCA5A5] cursor-pointer"
                  >
                    {deletingId === item.id ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Trash2 className="w-3.5 h-3.5" />
                    )}
                    <span>Delete</span>
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
