import React, { useState } from 'react';
import { Globe, ArrowRight, Clipboard, X, AlertCircle } from 'lucide-react';
import { ScanProgressIndicator } from './ScanProgressIndicator.tsx';
import type { ScanResultPayload } from '../../server/types/index.ts';

interface QuickUrlPanelProps {
  onScanComplete: (result: ScanResultPayload) => void;
}

export const QuickUrlPanel: React.FC<QuickUrlPanelProps> = ({ onScanComplete }) => {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) {
      setError('Please enter a website link to scan.');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const resp = await fetch('/api/scan/url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url.trim() }),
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

  const handlePaste = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setUrl(text.trim());
        setError(null);
      }
    } catch {
      // Clipboard permission not granted
    }
  };

  return (
    <div className="h-full rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] shadow-[0_2px_10px_rgba(56,41,31,0.04)] p-6 sm:p-8 flex flex-col justify-center">
      {loading ? (
        <ScanProgressIndicator scanType="url" targetLabel={url} />
      ) : (
        <div className="space-y-6">
          <div className="space-y-2">
            <h1 className="text-2xl sm:text-3xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4] tracking-tight text-balance">
              Scan a Link
            </h1>
            <p className="text-sm text-[#6F5A4B] dark:text-[#B8A596]">
              Paste any URL to check for phishing or malicious destinations.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-3.5">
            <div className="relative flex items-center">
              <Globe className="w-4 h-4 text-[#6F5A4B] dark:text-[#B8A596] absolute left-3.5 pointer-events-none" />
              <input
                type="text"
                value={url}
                onChange={(e) => {
                  setUrl(e.target.value);
                  if (error) setError(null);
                }}
                placeholder="https://example.com"
                aria-label="Website URL to scan"
                className="w-full pl-10 pr-20 py-3.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] text-sm text-[#38291F] dark:text-[#F5EFE4] placeholder:text-[#6F5A4B]/60 dark:placeholder:text-[#B8A596]/60 focus:outline-none focus:border-[#76543B] dark:focus:border-[#C69A6D]"
              />
              <div className="absolute right-2.5 flex items-center">
                {url ? (
                  <button
                    type="button"
                    onClick={() => setUrl('')}
                    className="p-1.5 text-[#6F5A4B] hover:text-[#38291F] dark:text-[#B8A596] dark:hover:text-[#F5EFE4] rounded-[2px] cursor-pointer"
                    aria-label="Clear URL"
                  >
                    <X className="w-4 h-4" />
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={handlePaste}
                    className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] cursor-pointer"
                  >
                    <Clipboard className="w-3 h-3" />
                    <span>Paste</span>
                  </button>
                )}
              </div>
            </div>

            {error && (
              <div className="p-3 rounded-[2px] bg-[#FEF2F2] dark:bg-[#451A1A] border border-[#DC2626] dark:border-[#991B1B] text-[#991B1B] dark:text-[#FCA5A5] text-xs flex items-center gap-2">
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={!url.trim()}
              className="w-full py-3.5 px-5 rounded-[2px] font-semibold text-sm bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] dark:hover:bg-[#D9B48F] disabled:opacity-50 disabled:cursor-not-allowed transition-colors flex items-center justify-center gap-2 cursor-pointer whitespace-nowrap"
            >
              <span>Scan URL</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </form>
        </div>
      )}
    </div>
  );
};
