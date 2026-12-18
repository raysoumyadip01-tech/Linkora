import React, { useState } from 'react';
import { Globe, ArrowRight, Loader2, Clipboard, X, AlertCircle } from 'lucide-react';
import { ScanProgressIndicator } from '../ScanProgressIndicator.tsx';
import type { ScanResultPayload } from '../../../server/types/index.ts';

interface UrlScannerProps {
  onScanComplete: (result: ScanResultPayload) => void;
}

export const UrlScanner: React.FC<UrlScannerProps> = ({ onScanComplete }) => {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!url.trim()) {
      setError('Please enter a website link to check.');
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
      // Clipboard access not granted
    }
  };

  const loadSample = (sampleUrl: string) => {
    setUrl(sampleUrl);
    setError(null);
  };

  if (loading) {
    return <ScanProgressIndicator scanType="url" targetLabel={url} />;
  }

  return (
    <div className="w-full max-w-2xl mx-auto space-y-6">
      <div className="text-center space-y-2">
        <h2 className="text-xl sm:text-2xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
          URL Scanner
        </h2>
        <p className="text-sm text-[#6F5A4B] dark:text-[#B8A596] max-w-md mx-auto">
          Check web links for phishing, deceptive redirects, and malicious hosts.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="relative flex items-center">
          <div className="absolute left-4 text-[#6F5A4B] dark:text-[#B8A596] pointer-events-none">
            <Globe className="w-5 h-5" />
          </div>

          <input
            type="text"
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              if (error) setError(null);
            }}
            placeholder="Paste link here (e.g. https://example.com/login)"
            className="w-full pl-12 pr-24 py-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] text-base placeholder:text-[#6F5A4B]/60 dark:placeholder:text-[#B8A596]/60 focus:outline-none focus:border-[#76543B] dark:focus:border-[#C69A6D]"
            disabled={loading}
          />

          <div className="absolute right-3 flex items-center gap-1.5">
            {url ? (
              <button
                type="button"
                onClick={() => setUrl('')}
                className="p-1.5 text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#38291F] dark:hover:text-[#F5EFE4] rounded-[2px] cursor-pointer"
                title="Clear input"
              >
                <X className="w-4 h-4" />
              </button>
            ) : (
              <button
                type="button"
                onClick={handlePaste}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-semibold rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] cursor-pointer"
                title="Paste from clipboard"
              >
                <Clipboard className="w-3.5 h-3.5" />
                <span>Paste</span>
              </button>
            )}
          </div>
        </div>

        {error && (
          <div className="p-3.5 rounded-[2px] bg-[#FEF2F2] dark:bg-[#451A1A] border border-[#DC2626] dark:border-[#991B1B] text-[#991B1B] dark:text-[#FCA5A5] text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <button
          type="submit"
          disabled={loading || !url.trim()}
          className="w-full py-3.5 px-6 rounded-[2px] font-semibold text-sm bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] dark:hover:bg-[#D9B48F] disabled:opacity-50 disabled:cursor-not-allowed transition-colors flex items-center justify-center gap-2 cursor-pointer"
        >
          {loading ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>Checking link...</span>
            </>
          ) : (
            <>
              <span>Check This Link</span>
              <ArrowRight className="w-4 h-4" />
            </>
          )}
        </button>
      </form>

      <div className="pt-2 text-center space-y-2">
        <div className="text-xs font-medium text-[#6F5A4B] dark:text-[#B8A596]">
          Try an example link:
        </div>
        <div className="flex flex-wrap items-center justify-center gap-2 text-xs">
          <button
            type="button"
            onClick={() => loadSample('https://wikipedia.org')}
            className="px-3 py-1.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/60 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] cursor-pointer"
          >
            wikipedia.org
          </button>
          <button
            type="button"
            onClick={() => loadSample('https://paypal.com@verify-account-security.example/login')}
            className="px-3 py-1.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/60 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] cursor-pointer"
          >
            Deceptive @ Link
          </button>
          <button
            type="button"
            onClick={() => loadSample('http://192.0.2.1/bank-login')}
            className="px-3 py-1.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/60 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] cursor-pointer"
          >
            Raw IP Link
          </button>
        </div>
      </div>
    </div>
  );
};
