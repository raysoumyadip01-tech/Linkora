import React, { useState } from 'react';
import { Search, ArrowRight, Loader2, AlertCircle } from 'lucide-react';
import { ScanProgressIndicator } from '../ScanProgressIndicator.tsx';
import type { ScanResultPayload } from '../../../server/types/index.ts';

interface DomainInspectorProps {
  onScanComplete: (result: ScanResultPayload) => void;
}

export const DomainInspector: React.FC<DomainInspectorProps> = ({ onScanComplete }) => {
  const [domain, setDomain] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!domain.trim()) {
      setError('Please enter a website or domain name to inspect.');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const resp = await fetch('/api/scan/domain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: domain.trim() }),
      });

      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || "We couldn't complete the security check right now. Please try again later.");
      }

      onScanComplete(data);
    } catch (err: unknown) {
      setError(
        err instanceof Error
          ? err.message
          : "We couldn't complete the security check right now. Please try again later."
      );
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return <ScanProgressIndicator scanType="domain" targetLabel={domain} />;
  }

  return (
    <div className="w-full max-w-2xl mx-auto space-y-6">
      <div className="text-center space-y-2">
        <h2 className="text-xl sm:text-2xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
          Website & Domain Inspector
        </h2>
        <p className="text-sm text-[#6F5A4B] dark:text-[#B8A596] max-w-md mx-auto">
          Inspect HTTPS/TLS encryption, HTTP security headers, cookie attributes, DNS records, and hosting reputation.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="relative flex items-center">
          <div className="absolute left-4 text-[#6F5A4B] dark:text-[#B8A596] pointer-events-none">
            <Search className="w-5 h-5" />
          </div>

          <input
            type="text"
            value={domain}
            onChange={(e) => {
              setDomain(e.target.value);
              if (error) setError(null);
            }}
            placeholder="Enter website domain (e.g. wikipedia.org)"
            className="w-full pl-12 pr-4 py-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] text-base placeholder:text-[#6F5A4B]/60 dark:placeholder:text-[#B8A596]/60 focus:outline-none focus:border-[#76543B] dark:focus:border-[#C69A6D]"
            disabled={loading}
          />
        </div>

        {error && (
          <div className="p-3.5 rounded-[2px] bg-[#FEF2F2] dark:bg-[#451A1A] border border-[#DC2626] dark:border-[#991B1B] text-[#991B1B] dark:text-[#FCA5A5] text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <button
          type="submit"
          disabled={loading || !domain.trim()}
          className="w-full py-3.5 px-6 rounded-[2px] font-semibold text-sm bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] dark:hover:bg-[#D9B48F] disabled:opacity-50 disabled:cursor-not-allowed transition-colors flex items-center justify-center gap-2 cursor-pointer"
        >
          {loading ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>Inspecting domain...</span>
            </>
          ) : (
            <>
              <span>Inspect Website Domain</span>
              <ArrowRight className="w-4 h-4" />
            </>
          )}
        </button>
      </form>

      <div className="pt-2 text-center space-y-2">
        <div className="text-xs font-medium text-[#6F5A4B] dark:text-[#B8A596]">
          Try an example domain:
        </div>
        <div className="flex flex-wrap items-center justify-center gap-2 text-xs">
          <button
            type="button"
            onClick={() => {
              setDomain('wikipedia.org');
              setError(null);
            }}
            className="px-3 py-1.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/60 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] cursor-pointer"
          >
            wikipedia.org
          </button>
          <button
            type="button"
            onClick={() => {
              setDomain('github.com');
              setError(null);
            }}
            className="px-3 py-1.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/60 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] cursor-pointer"
          >
            github.com
          </button>
        </div>
      </div>
    </div>
  );
};
