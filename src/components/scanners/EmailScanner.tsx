import React, { useState } from 'react';
import { Mail, Upload, ArrowRight, Loader2, FileText, AlertCircle } from 'lucide-react';
import { ScanProgressIndicator } from '../ScanProgressIndicator.tsx';
import type { ScanResultPayload } from '../../../server/types/index.ts';

interface EmailScannerProps {
  onScanComplete: (result: ScanResultPayload) => void;
}

export const EmailScanner: React.FC<EmailScannerProps> = ({ onScanComplete }) => {
  const [mode, setMode] = useState<'paste' | 'file'>('paste');
  const [content, setContent] = useState('');
  const [fileName, setFileName] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!content.trim()) {
      setError('Please paste email text or upload an .eml file to check.');
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const resp = await fetch('/api/scan/email', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          content,
          isEml: mode === 'file' || /^(From|Received|Authentication-Results):/im.test(content.slice(0, 500)),
        }),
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

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    if (file.size > 2_000_000) {
      setError('Email file exceeds the 2MB maximum size limit.');
      return;
    }

    setFileName(file.name);
    setError(null);

    const reader = new FileReader();
    reader.onerror = () => {
      setError('We could not read that email file.');
    };
    reader.onload = (event) => {
      setContent(String(event.target?.result || ''));
    };
    reader.readAsText(file);
  };

  const loadPhishingSample = () => {
    const sample = `From: "PayPal Account Security" <support@service-alert-center.example>
Reply-To: security-reply@scam-collector.example
Subject: Immediate Action Required: Unauthorized Transaction Detected
Date: Thu, 17 Dec 2026 10:20:00 +0000

Dear Valued Customer,

We detected an unauthorized payment of $849.00 from your account.

Your account has been temporarily locked to prevent further fraud. You have 24 hours to dispute this transaction and confirm your password before your account is closed.

Please verify your identity immediately:
https://paypal.com@verify-account-dispute.example/login

Thank you,
PayPal Security Department`;

    setMode('paste');
    setContent(sample);
    setFileName('sample_phishing_email.eml');
    setError(null);
  };

  if (loading) {
    return <ScanProgressIndicator scanType="email" targetLabel={fileName || 'Email Message'} />;
  }

  return (
    <div className="w-full max-w-2xl mx-auto space-y-6">
      <div className="text-center space-y-2">
        <h2 className="text-xl sm:text-2xl font-display font-bold text-[#38291F] dark:text-[#F5EFE4]">
          Email Phishing Checker
        </h2>
        <p className="text-sm text-[#6F5A4B] dark:text-[#B8A596] max-w-md mx-auto">
          Check emails for spoofing, manipulation cues, links, and risky attachments.
        </p>
      </div>

      {/* Mode Switcher */}
      <div className="flex rounded-[2px] p-1 bg-[#F5EFE4] dark:bg-[#1C1511] max-w-xs mx-auto border border-[#E6D8C6] dark:border-[#3D3027]">
        <button
          type="button"
          onClick={() => setMode('paste')}
          className={`flex-1 py-2 text-xs font-semibold rounded-[2px] flex items-center justify-center gap-1.5 transition-colors cursor-pointer ${
            mode === 'paste'
              ? 'bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4] border border-[#E6D8C6] dark:border-[#3D3027]'
              : 'text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#38291F]'
          }`}
        >
          <FileText className="w-3.5 h-3.5" />
          <span>Paste Email</span>
        </button>
        <button
          type="button"
          onClick={() => setMode('file')}
          className={`flex-1 py-2 text-xs font-semibold rounded-[2px] flex items-center justify-center gap-1.5 transition-colors cursor-pointer ${
            mode === 'file'
              ? 'bg-[#FFFCF6] dark:bg-[#261D17] text-[#38291F] dark:text-[#F5EFE4] border border-[#E6D8C6] dark:border-[#3D3027]'
              : 'text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#38291F]'
          }`}
        >
          <Upload className="w-3.5 h-3.5" />
          <span>Upload .EML</span>
        </button>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        {mode === 'paste' ? (
          <textarea
            rows={8}
            value={content}
            onChange={(e) => {
              setContent(e.target.value);
              if (error) setError(null);
            }}
            placeholder="Paste email text here (include sender address, subject, and any links)..."
            className="w-full p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] text-sm placeholder:text-[#6F5A4B]/60 dark:placeholder:text-[#B8A596]/60 focus:outline-none focus:border-[#76543B] dark:focus:border-[#C69A6D]"
            disabled={loading}
          />
        ) : (
          <div className="space-y-3">
            <label
              htmlFor="eml-file-input"
              className="flex flex-col items-center justify-center p-8 rounded-[2px] border border-dashed border-[#C69A6D] dark:border-[#76543B] bg-[#F5EFE4]/40 dark:bg-[#1C1511]/40 hover:bg-[#F5EFE4]/80 dark:hover:bg-[#1C1511] cursor-pointer transition-colors"
            >
              <Mail className="w-10 h-10 text-[#76543B] dark:text-[#C69A6D] mb-2 stroke-[1.5]" />
              <span className="text-sm font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                {fileName ? fileName : 'Choose an .eml email file'}
              </span>
              <span className="text-xs text-[#6F5A4B] dark:text-[#B8A596] mt-1">
                Includes original headers (SPF, DKIM, DMARC) when present (max 2MB)
              </span>
              <input
                id="eml-file-input"
                type="file"
                accept=".eml,.msg,message/rfc822,text/plain"
                className="hidden"
                onChange={handleFileUpload}
              />
            </label>

            {content && (
              <div className="p-3 rounded-[2px] bg-[#F5EFE4] dark:bg-[#1C1511] border border-[#E6D8C6] dark:border-[#3D3027] text-xs font-mono text-[#6F5A4B] dark:text-[#B8A596] max-h-24 overflow-y-auto">
                {content.slice(0, 260)}...
              </div>
            )}
          </div>
        )}

        {error && (
          <div className="p-3.5 rounded-[2px] bg-[#FEF2F2] dark:bg-[#451A1A] border border-[#DC2626] dark:border-[#991B1B] text-[#991B1B] dark:text-[#FCA5A5] text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <button
          type="submit"
          disabled={loading || !content.trim()}
          className="w-full py-3.5 px-6 rounded-[2px] font-semibold text-sm bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] hover:bg-[#5D422E] dark:hover:bg-[#D9B48F] disabled:opacity-50 disabled:cursor-not-allowed transition-colors flex items-center justify-center gap-2 cursor-pointer"
        >
          {loading ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>Checking email...</span>
            </>
          ) : (
            <>
              <span>Check This Email</span>
              <ArrowRight className="w-4 h-4" />
            </>
          )}
        </button>
      </form>

      <div className="pt-1 text-center">
        <button
          type="button"
          onClick={loadPhishingSample}
          className="text-xs font-semibold text-[#76543B] dark:text-[#C69A6D] hover:underline underline-offset-4 cursor-pointer"
        >
          Load sample suspicious email
        </button>
      </div>
    </div>
  );
};
