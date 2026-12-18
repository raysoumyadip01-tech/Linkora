import React, { useState, useEffect, useCallback } from 'react';
import {
  Link2,
  Shield,
  KeyRound,
  RefreshCw,
  Hash,
  Binary,
  Globe2,
  Radar,
  Copy,
  Check,
  RotateCcw,
  Eye,
  EyeOff,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Loader2,
  ArrowLeftRight,
  Lock,
  Info,
} from 'lucide-react';
import {
  compareHashDigests,
  computeShaHash,
  decodeAndInspectUrl,
  decodeBase64Utf8,
  encodeBase64Utf8,
  evaluatePasswordStrength,
  generateSecurePassword,
  type DecodedUrlReport,
  type HashAlgorithm,
  type PasswordGeneratorOptions,
} from '../utils/cyberTools.ts';
import type {
  DnsLookupResult,
  HeaderAnalyzerResult,
  ReputationLookupResult,
} from '../../server/types/index.ts';

type ToolId =
  | 'link-decoder'
  | 'header-analyzer'
  | 'password-strength'
  | 'password-generator'
  | 'hash-generator'
  | 'base64'
  | 'dns-lookup'
  | 'reputation';

interface ToolMeta {
  id: ToolId;
  name: string;
  shortDesc: string;
  modeLabel: 'Client-Side' | 'Server Lookup';
  icon: React.ReactNode;
}

const TOOLS: ToolMeta[] = [
  {
    id: 'link-decoder',
    name: 'Link Decoder',
    shortDesc: 'Unpack query params, redirects & tracking',
    modeLabel: 'Client-Side',
    icon: <Link2 className="w-4 h-4 shrink-0" />,
  },
  {
    id: 'header-analyzer',
    name: 'HTTP Security Header Analyzer',
    shortDesc: 'Inspect 7 live response security headers',
    modeLabel: 'Server Lookup',
    icon: <Shield className="w-4 h-4 shrink-0" />,
  },
  {
    id: 'password-strength',
    name: 'Password Strength Checker',
    shortDesc: 'Entropy & pattern audit (never leaves device)',
    modeLabel: 'Client-Side',
    icon: <KeyRound className="w-4 h-4 shrink-0" />,
  },
  {
    id: 'password-generator',
    name: 'Secure Password Generator',
    shortDesc: 'CSPRNG passwords with unbiased randomness',
    modeLabel: 'Client-Side',
    icon: <RefreshCw className="w-4 h-4 shrink-0" />,
  },
  {
    id: 'hash-generator',
    name: 'SHA-256 / SHA-512 Hash Generator',
    shortDesc: 'Compute & verify cryptographic digests',
    modeLabel: 'Client-Side',
    icon: <Hash className="w-4 h-4 shrink-0" />,
  },
  {
    id: 'base64',
    name: 'Base64 Encoder & Decoder',
    shortDesc: 'UTF-8 & URL-safe Base64 conversion',
    modeLabel: 'Client-Side',
    icon: <Binary className="w-4 h-4 shrink-0" />,
  },
  {
    id: 'dns-lookup',
    name: 'DNS Lookup',
    shortDesc: 'Query A, AAAA, MX, TXT, NS, CNAME & CAA',
    modeLabel: 'Server Lookup',
    icon: <Globe2 className="w-4 h-4 shrink-0" />,
  },
  {
    id: 'reputation',
    name: 'IP & Domain Reputation Checker',
    shortDesc: 'Check threat feeds safely against public targets',
    modeLabel: 'Server Lookup',
    icon: <Radar className="w-4 h-4 shrink-0" />,
  },
];

function useCopyState() {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyText = useCallback(async (key: string, text: string) => {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1800);
    } catch {
      // Clipboard API fallback not needed if denied
    }
  }, []);

  return { copiedKey, copyText };
}

const DEFAULT_GENERATOR_OPTS: PasswordGeneratorOptions = {
  length: 20,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  excludeAmbiguous: false,
};

export const CybersecurityToolsLabPage: React.FC = () => {
  const [activeTool, setActiveTool] = useState<ToolId>('link-decoder');
  const { copiedKey, copyText } = useCopyState();

  // 1. Link Decoder State
  const [linkInput, setLinkInput] = useState('');
  const [linkReport, setLinkReport] = useState<DecodedUrlReport | null>(null);

  // 2. HTTP Security Header Analyzer State
  const [headerUrlInput, setHeaderUrlInput] = useState('');
  const [headerLoading, setHeaderLoading] = useState(false);
  const [headerError, setHeaderError] = useState('');
  const [headerResult, setHeaderResult] = useState<HeaderAnalyzerResult | null>(null);

  // 3. Password Strength Checker State (100% local state, never transmitted/stored)
  const [passwordInput, setPasswordInput] = useState('');
  const [showPasswordCheck, setShowPasswordCheck] = useState(false);

  // 4. Secure Password Generator State (100% local CSPRNG, never transmitted/stored)
  const [genOptions, setGenOptions] = useState<PasswordGeneratorOptions>(DEFAULT_GENERATOR_OPTS);
  const [generatedPassword, setGeneratedPassword] = useState(() =>
    generateSecurePassword(DEFAULT_GENERATOR_OPTS)
  );
  const [genError, setGenError] = useState('');

  // 5. SHA-256 / SHA-512 Hash Generator State
  const [hashInput, setHashInput] = useState('');
  const [hashAlgo, setHashAlgo] = useState<HashAlgorithm>('SHA-256');
  const [hashUppercase, setHashUppercase] = useState(false);
  const [hashOutput, setHashOutput] = useState('');
  const [hashVerifyInput, setHashVerifyInput] = useState('');
  const [hashError, setHashError] = useState('');

  // 6. Base64 Encoder & Decoder State
  const [b64Mode, setB64Mode] = useState<'encode' | 'decode'>('encode');
  const [b64UrlSafe, setB64UrlSafe] = useState(false);
  const [b64Input, setB64Input] = useState('');
  const [b64Output, setB64Output] = useState('');
  const [b64Error, setB64Error] = useState('');

  // 7. DNS Lookup State
  const [dnsInput, setDnsInput] = useState('');
  const [dnsLoading, setDnsLoading] = useState(false);
  const [dnsError, setDnsError] = useState('');
  const [dnsResult, setDnsResult] = useState<DnsLookupResult | null>(null);

  // 8. IP & Domain Reputation Checker State
  const [repInput, setRepInput] = useState('');
  const [repLoading, setRepLoading] = useState(false);
  const [repError, setRepError] = useState('');
  const [repResult, setRepResult] = useState<ReputationLookupResult | null>(null);

  // Compute SHA hash automatically whenever input/algorithm/case updates
  useEffect(() => {
    let cancelled = false;
    if (!hashInput) {
      setHashOutput('');
      setHashError('');
      return;
    }
    computeShaHash(hashInput, hashAlgo, hashUppercase)
      .then((hex) => {
        if (!cancelled) {
          setHashOutput(hex);
          setHashError('');
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          setHashOutput('');
          setHashError(err instanceof Error ? err.message : 'Hashing failed.');
        }
      });
    return () => {
      cancelled = true;
    };
  }, [hashInput, hashAlgo, hashUppercase]);

  // Compute Base64 live whenever input/mode/urlSafe updates
  useEffect(() => {
    if (!b64Input) {
      setB64Output('');
      setB64Error('');
      return;
    }
    try {
      const result =
        b64Mode === 'encode'
          ? encodeBase64Utf8(b64Input, b64UrlSafe)
          : decodeBase64Utf8(b64Input, b64UrlSafe);
      setB64Output(result);
      setB64Error('');
    } catch (err: unknown) {
      setB64Output('');
      setB64Error(err instanceof Error ? err.message : 'Conversion failed.');
    }
  }, [b64Input, b64Mode, b64UrlSafe]);

  // Handlers
  const handleDecodeLink = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setLinkReport(decodeAndInspectUrl(linkInput));
  };

  const handleAnalyzeHeaders = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!headerUrlInput.trim()) {
      setHeaderError('Enter a public website URL to inspect its HTTP security headers.');
      return;
    }
    setHeaderLoading(true);
    setHeaderError('');
    try {
      const resp = await fetch('/api/workspace/tools/headers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: headerUrlInput.trim() }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setHeaderResult(null);
        setHeaderError(data.error || 'Could not inspect HTTP headers for this URL.');
        return;
      }
      setHeaderResult(data.result);
    } catch {
      setHeaderResult(null);
      setHeaderError('Network error while checking HTTP security headers.');
    } finally {
      setHeaderLoading(false);
    }
  };

  const handleRegeneratePassword = (nextOpts: PasswordGeneratorOptions = genOptions) => {
    try {
      const pwd = generateSecurePassword(nextOpts);
      setGeneratedPassword(pwd);
      setGenError('');
    } catch (err: unknown) {
      setGenError(err instanceof Error ? err.message : 'Could not generate password.');
    }
  };

  const updateGenOption = <K extends keyof PasswordGeneratorOptions>(
    key: K,
    value: PasswordGeneratorOptions[K]
  ) => {
    const next = { ...genOptions, [key]: value };
    setGenOptions(next);
    handleRegeneratePassword(next);
  };

  const handleDnsLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!dnsInput.trim()) {
      setDnsError('Enter a public domain name (such as example.com).');
      return;
    }
    setDnsLoading(true);
    setDnsError('');
    try {
      const resp = await fetch('/api/workspace/tools/dns', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: dnsInput.trim() }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setDnsResult(null);
        setDnsError(data.error || 'Could not complete DNS lookup.');
        return;
      }
      setDnsResult(data.result);
    } catch {
      setDnsResult(null);
      setDnsError('Network error while performing DNS lookup.');
    } finally {
      setDnsLoading(false);
    }
  };

  const handleReputationCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!repInput.trim()) {
      setRepError('Enter a public IP address or domain name.');
      return;
    }
    setRepLoading(true);
    setRepError('');
    try {
      const resp = await fetch('/api/workspace/tools/reputation', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target: repInput.trim() }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setRepResult(null);
        setRepError(data.error || 'Could not check IP or domain reputation.');
        return;
      }
      setRepResult(data.result);
    } catch {
      setRepResult(null);
      setRepError('Network error while checking threat intelligence feeds.');
    } finally {
      setRepLoading(false);
    }
  };

  const passwordReport = evaluatePasswordStrength(passwordInput);
  const generatedStrength = evaluatePasswordStrength(generatedPassword);
  const hashComparison = hashOutput ? compareHashDigests(hashOutput, hashVerifyInput) : null;

  const strengthBarColor =
    passwordReport.score >= 80
      ? 'bg-[#2E6F40] dark:bg-[#6EE7B7]'
      : passwordReport.score >= 60
      ? 'bg-[#76543B] dark:bg-[#C69A6D]'
      : passwordReport.score >= 35
      ? 'bg-[#B45309] dark:bg-[#F59E0B]'
      : 'bg-[#991B1B] dark:bg-[#FCA5A5]';

  const currentMeta = TOOLS.find((t) => t.id === activeTool)!;

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-4 border-b border-[#E6D8C6] dark:border-[#3D3027]">
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-[#76543B] dark:text-[#C69A6D]">
            Interactive Utilities
          </p>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-[#38291F] dark:text-[#F5EFE4] mt-1">
            Cybersecurity Tools Lab
          </h1>
          <p className="text-xs sm:text-sm text-[#6F5A4B] dark:text-[#B8A596] mt-1 max-w-2xl">
            Eight focused diagnostic, cryptographic, and inspection utilities. Password tools and encoders run 100% locally in your browser; network lookups enforce strict SSRF protection.
          </p>
        </div>
      </div>

      {/* 8-Tool Selector Grid */}
      <section aria-label="Cybersecurity tools selector">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          {TOOLS.map((tool) => {
            const isSelected = activeTool === tool.id;
            return (
              <button
                key={tool.id}
                type="button"
                onClick={() => setActiveTool(tool.id)}
                className={`text-left p-3.5 rounded-[2px] border transition-colors cursor-pointer flex flex-col justify-between gap-2 ${
                  isSelected
                    ? 'border-[#76543B] dark:border-[#C69A6D] bg-[#FFFCF6] dark:bg-[#261D17] shadow-[0_2px_8px_rgba(56,41,31,0.06)]'
                    : 'border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6]/60 dark:bg-[#261D17]/60 hover:border-[#C69A6D] dark:hover:border-[#76543B]'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div
                    className={`w-7 h-7 rounded-[2px] border flex items-center justify-center ${
                      isSelected
                        ? 'bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] border-[#76543B] dark:border-[#C69A6D]'
                        : 'bg-[#F5EFE4] dark:bg-[#1C1511] text-[#76543B] dark:text-[#C69A6D] border-[#E6D8C6] dark:border-[#3D3027]'
                    }`}
                  >
                    {tool.icon}
                  </div>
                  <span className="text-[10px] font-mono uppercase tracking-wider px-1.5 py-0.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-[#6F5A4B] dark:text-[#B8A596] bg-[#F5EFE4]/70 dark:bg-[#1C1511]">
                    {tool.modeLabel}
                  </span>
                </div>
                <div>
                  <h2 className="text-xs font-bold text-[#38291F] dark:text-[#F5EFE4] leading-snug">
                    {tool.name}
                  </h2>
                  <p className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596] mt-0.5 line-clamp-1">
                    {tool.shortDesc}
                  </p>
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Active Tool Workspace */}
      <section className="rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] p-5 sm:p-7 shadow-[0_2px_10px_rgba(56,41,31,0.04)]">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-4 mb-5 border-b border-[#E6D8C6] dark:border-[#3D3027]">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-[2px] bg-[#F5EFE4] dark:bg-[#1C1511] border border-[#E6D8C6] dark:border-[#3D3027] flex items-center justify-center text-[#76543B] dark:text-[#C69A6D]">
              {currentMeta.icon}
            </div>
            <div>
              <h2 className="font-display text-lg sm:text-xl font-bold text-[#38291F] dark:text-[#F5EFE4]">
                {currentMeta.name}
              </h2>
              <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                {currentMeta.shortDesc}
              </p>
            </div>
          </div>
          <span className="text-[11px] font-mono px-2.5 py-1 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4] dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4]">
            {currentMeta.modeLabel === 'Client-Side' ? 'Runs 100% locally in browser' : 'Safe server-side inspection'}
          </span>
        </div>

        {/* ================================================================ */}
        {/* 1. LINK DECODER                                                  */}
        {/* ================================================================ */}
        {activeTool === 'link-decoder' && (
          <div className="space-y-5">
            <form onSubmit={handleDecodeLink} className="space-y-3">
              <label htmlFor="link-decoder-input" className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                Paste encoded or suspicious link (inspected safely as plain text — never opened automatically)
              </label>
              <div className="flex flex-col sm:flex-row gap-2.5">
                <input
                  id="link-decoder-input"
                  type="text"
                  value={linkInput}
                  onChange={(e) => setLinkInput(e.target.value)}
                  placeholder="https://example.com/redirect?url=https%3A%2F%2Ftarget.example&utm_source=email"
                  className="flex-1 px-3.5 py-2.5 text-xs font-mono rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] placeholder-[#8C7A6B] focus:outline-none focus:border-[#76543B] dark:focus:border-[#C69A6D]"
                />
                <button
                  type="submit"
                  className="px-4 py-2.5 rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] text-xs font-semibold hover:bg-[#5D422E] transition-colors whitespace-nowrap cursor-pointer"
                >
                  Decode Link
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setLinkInput('');
                    setLinkReport(null);
                  }}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-xs font-medium text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#38291F] dark:hover:text-[#F5EFE4] cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Reset</span>
                </button>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">
                <span>Example:</span>
                <button
                  type="button"
                  onClick={() => {
                    const sample =
                      'https://trusted-portal.example/click?next=https%3A%2F%2Fxn--pypal-4ve.example%2Flogin%3Fuser%3Dvictim&utm_source=newsletter&fbclid=IwAR12345';
                    setLinkInput(sample);
                    setLinkReport(decodeAndInspectUrl(sample));
                  }}
                  className="underline underline-offset-2 text-[#76543B] dark:text-[#C69A6D] cursor-pointer"
                >
                  Load encoded redirect & tracking example
                </button>
              </div>
            </form>

            {linkReport && !linkReport.valid && (
              <div className="p-3.5 rounded-[2px] border border-[#FCA5A5] dark:border-[#7F1D1D] bg-[#FEF2F2] dark:bg-[#2A1515] text-xs text-[#991B1B] dark:text-[#FCA5A5]">
                {linkReport.error}
              </div>
            )}

            {linkReport && linkReport.valid && (
              <div className="space-y-4">
                {linkReport.warnings.length > 0 ? (
                  <div className="p-4 rounded-[2px] border border-[#F59E0B] dark:border-[#92400E] bg-[#FFFBEB] dark:bg-[#2A2012] space-y-1.5">
                    <div className="flex items-center gap-2 text-xs font-bold text-[#92400E] dark:text-[#FCD34D]">
                      <AlertTriangle className="w-4 h-4 shrink-0" />
                      <span>Safety Notices ({linkReport.warnings.length})</span>
                    </div>
                    <ul className="list-disc pl-5 space-y-1 text-xs text-[#78350F] dark:text-[#FDE68A]">
                      {linkReport.warnings.map((w, idx) => (
                        <li key={idx} className="break-all">{w}</li>
                      ))}
                    </ul>
                  </div>
                ) : (
                  <div className="p-3.5 rounded-[2px] border border-[#BBF7D0] dark:border-[#166534] bg-[#F0FDF4] dark:bg-[#13251A] flex items-center gap-2 text-xs text-[#166534] dark:text-[#86EFAC]">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>No obfuscation tricks, dangerous URI schemes, or embedded redirect URLs detected in link structure.</span>
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                  <div className="p-3 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511]">
                    <p className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">Protocol</p>
                    <p className="text-xs font-mono font-semibold text-[#38291F] dark:text-[#F5EFE4] mt-0.5">
                      {linkReport.protocol} {linkReport.assumedScheme ? '(assumed)' : ''}
                    </p>
                  </div>
                  <div className="p-3 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511]">
                    <p className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">Destination Hostname</p>
                    <p className="text-xs font-mono font-semibold text-[#38291F] dark:text-[#F5EFE4] mt-0.5 break-all">
                      {linkReport.hostname}
                    </p>
                  </div>
                  <div className="p-3 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511]">
                    <p className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">Path</p>
                    <p className="text-xs font-mono font-semibold text-[#38291F] dark:text-[#F5EFE4] mt-0.5 break-all">
                      {linkReport.decodedPathname || '/'}
                    </p>
                  </div>
                  <div className="p-3 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511]">
                    <p className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">Query & Tracking Params</p>
                    <p className="text-xs font-mono font-semibold text-[#38291F] dark:text-[#F5EFE4] mt-0.5">
                      {linkReport.queryParams.length} total ({linkReport.trackingCount} tracking)
                    </p>
                  </div>
                </div>

                {/* Decoded Plain-Text URL */}
                <div className="p-3.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
                      Human-Readable Decoded URL (Non-Clickable)
                    </span>
                    <button
                      type="button"
                      onClick={() => copyText('decoded-url', linkReport.decodedFullUrl)}
                      className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#76543B] dark:text-[#C69A6D] cursor-pointer"
                    >
                      {copiedKey === 'decoded-url' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedKey === 'decoded-url' ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  <p className="text-xs font-mono break-all text-[#38291F] dark:text-[#F5EFE4] select-all">
                    {linkReport.decodedFullUrl}
                  </p>
                </div>

                {linkReport.trackingCount > 0 && linkReport.cleanUrlWithoutTracking && (
                  <div className="p-3.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-semibold uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
                        Tracking-Free URL ({linkReport.trackingCount} tracker{linkReport.trackingCount === 1 ? '' : 's'} removed)
                      </span>
                      <button
                        type="button"
                        onClick={() => copyText('clean-url', linkReport.cleanUrlWithoutTracking)}
                        className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#76543B] dark:text-[#C69A6D] cursor-pointer"
                      >
                        {copiedKey === 'clean-url' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                        <span>{copiedKey === 'clean-url' ? 'Copied' : 'Copy Clean URL'}</span>
                      </button>
                    </div>
                    <p className="text-xs font-mono break-all text-[#38291F] dark:text-[#F5EFE4] select-all">
                      {linkReport.cleanUrlWithoutTracking}
                    </p>
                  </div>
                )}

                {linkReport.queryParams.length > 0 && (
                  <div className="border border-[#E6D8C6] dark:border-[#3D3027] rounded-[2px] overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="bg-[#F5EFE4]/70 dark:bg-[#1C1511] border-b border-[#E6D8C6] dark:border-[#3D3027] text-[11px] uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
                          <th className="py-2.5 px-3">Parameter</th>
                          <th className="py-2.5 px-3">Decoded Value</th>
                          <th className="py-2.5 px-3">Classification</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#E6D8C6] dark:divide-[#3D3027]">
                        {linkReport.queryParams.map((param, idx) => (
                          <tr key={`${param.key}-${idx}`}>
                            <td className="py-2.5 px-3 font-mono font-semibold text-[#38291F] dark:text-[#F5EFE4] align-top">
                              {param.key}
                            </td>
                            <td className="py-2.5 px-3 font-mono break-all text-[#6F5A4B] dark:text-[#B8A596] align-top">
                              {param.decodedValue || '(empty)'}
                            </td>
                            <td className="py-2.5 px-3 align-top whitespace-nowrap">
                              {param.isRedirectTarget ? (
                                <span className="inline-block px-2 py-0.5 text-[10px] font-mono uppercase rounded-[2px] border border-[#F59E0B] bg-[#FFFBEB] dark:bg-[#2A2012] text-[#92400E] dark:text-[#FCD34D]">
                                  Redirect Target
                                </span>
                              ) : param.isTracking ? (
                                <span className="inline-block px-2 py-0.5 text-[10px] font-mono uppercase rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4] dark:bg-[#1C1511] text-[#6F5A4B] dark:text-[#B8A596]">
                                  Tracking
                                </span>
                              ) : (
                                <span className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">Standard</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* ================================================================ */}
        {/* 2. HTTP SECURITY HEADER ANALYZER                                 */}
        {/* ================================================================ */}
        {activeTool === 'header-analyzer' && (
          <div className="space-y-5">
            <form onSubmit={handleAnalyzeHeaders} className="space-y-3">
              <label htmlFor="header-url-input" className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                Public website URL to inspect live HTTP security response headers
              </label>
              <div className="flex flex-col sm:flex-row gap-2.5">
                <input
                  id="header-url-input"
                  type="text"
                  value={headerUrlInput}
                  onChange={(e) => setHeaderUrlInput(e.target.value)}
                  placeholder="https://example.com"
                  className="flex-1 px-3.5 py-2.5 text-xs font-mono rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] placeholder-[#8C7A6B] focus:outline-none focus:border-[#76543B] dark:focus:border-[#C69A6D]"
                />
                <button
                  type="submit"
                  disabled={headerLoading}
                  className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] text-xs font-semibold hover:bg-[#5D422E] transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
                >
                  {headerLoading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>{headerLoading ? 'Inspecting...' : 'Inspect Headers'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setHeaderUrlInput('');
                    setHeaderError('');
                    setHeaderResult(null);
                  }}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-xs font-medium text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#38291F] dark:hover:text-[#F5EFE4] cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Reset</span>
                </button>
              </div>
            </form>

            {headerError && (
              <div className="p-3.5 rounded-[2px] border border-[#FCA5A5] dark:border-[#7F1D1D] bg-[#FEF2F2] dark:bg-[#2A1515] text-xs text-[#991B1B] dark:text-[#FCA5A5]">
                {headerError}
              </div>
            )}

            {headerResult && (
              <div className="space-y-4">
                <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div>
                    <p className="text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                      {headerResult.summary}
                    </p>
                    <p className="text-[11px] font-mono text-[#6F5A4B] dark:text-[#B8A596] mt-1 break-all">
                      Final URL: {headerResult.finalUrl}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      copyText(
                        'header-summary',
                        `${headerResult.finalUrl} (${headerResult.passedCount}/${headerResult.headers.length} passed)\n` +
                          headerResult.headers
                            .map((h) => `${h.displayName}: ${h.status.toUpperCase()}${h.observedValue ? ` (${h.observedValue})` : ''}`)
                            .join('\n')
                      )
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-[11px] font-semibold text-[#76543B] dark:text-[#C69A6D] cursor-pointer shrink-0"
                  >
                    {copiedKey === 'header-summary' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedKey === 'header-summary' ? 'Copied' : 'Copy Report'}</span>
                  </button>
                </div>

                <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                  <div className="p-3 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/30 dark:bg-[#1C1511]">
                    <p className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">HTTP Status</p>
                    <p className="text-xs font-mono font-bold text-[#38291F] dark:text-[#F5EFE4] mt-0.5">
                      {headerResult.statusCode ?? 'Unavailable'}
                    </p>
                  </div>
                  <div className="p-3 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/30 dark:bg-[#1C1511]">
                    <p className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">HTTPS / TLS</p>
                    <p className="text-xs font-mono font-bold text-[#38291F] dark:text-[#F5EFE4] mt-0.5">
                      {headerResult.httpsUsed ? (headerResult.tlsVerifiedOnFetch ? 'HTTPS Verified' : 'HTTPS Used') : 'Plain HTTP'}
                    </p>
                  </div>
                  <div className="p-3 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/30 dark:bg-[#1C1511]">
                    <p className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">HTTP → HTTPS Redirect</p>
                    <p className="text-xs font-mono font-bold text-[#38291F] dark:text-[#F5EFE4] mt-0.5">
                      {headerResult.httpRedirectsToHttps === 'yes'
                        ? 'Enforced'
                        : headerResult.httpRedirectsToHttps === 'no'
                        ? 'Not Redirected'
                        : 'Not Checked'}
                    </p>
                  </div>
                  <div className="p-3 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/30 dark:bg-[#1C1511]">
                    <p className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596]">Headers Passed</p>
                    <p className="text-xs font-mono font-bold text-[#38291F] dark:text-[#F5EFE4] mt-0.5">
                      {headerResult.passedCount} / {headerResult.headers.length}
                    </p>
                  </div>
                </div>

                <div className="space-y-2.5">
                  {headerResult.headers.map((h) => {
                    const isPassed = h.status === 'detected';
                    const isMissing = h.status === 'missing';
                    const isMisconfig = h.status === 'misconfigured';
                    return (
                      <div
                        key={h.headerName}
                        className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h3 className="text-xs font-bold text-[#38291F] dark:text-[#F5EFE4]">
                            {h.displayName}
                          </h3>
                          <span
                            className={`text-[10px] font-mono uppercase px-2 py-0.5 rounded-[2px] border ${
                              isPassed
                                ? 'border-[#BBF7D0] dark:border-[#166534] bg-[#F0FDF4] dark:bg-[#13251A] text-[#166534] dark:text-[#86EFAC]'
                                : isMissing || isMisconfig
                                ? 'border-[#FDE68A] dark:border-[#92400E] bg-[#FFFBEB] dark:bg-[#2A2012] text-[#92400E] dark:text-[#FCD34D]'
                                : 'border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4] dark:bg-[#261D17] text-[#6F5A4B] dark:text-[#B8A596]'
                            }`}
                          >
                            {h.status.replace('_', ' ')}
                          </span>
                        </div>
                        <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                          <strong className="text-[#38291F] dark:text-[#F5EFE4]">Purpose:</strong> {h.purpose}
                        </p>
                        {h.observedValue && (
                          <p className="text-[11px] font-mono break-all px-2.5 py-1.5 rounded-[2px] bg-[#F5EFE4]/70 dark:bg-[#261D17] border border-[#E6D8C6] dark:border-[#3D3027] text-[#38291F] dark:text-[#F5EFE4]">
                            Observed: {h.observedValue}
                          </p>
                        )}
                        {h.issueDetail && (
                          <p className="text-xs text-[#92400E] dark:text-[#FCD34D]">
                            <strong>Finding:</strong> {h.issueDetail}
                          </p>
                        )}
                        <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                          <strong className="text-[#38291F] dark:text-[#F5EFE4]">Why it matters:</strong> {h.whyItMatters}
                        </p>
                        {h.recommendation && !isPassed && (
                          <p className="text-xs text-[#76543B] dark:text-[#C69A6D]">
                            <strong>Recommendation:</strong> {h.recommendation}
                          </p>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        )}

        {/* ================================================================ */}
        {/* 3. PASSWORD STRENGTH CHECKER (100% CLIENT-SIDE)                  */}
        {/* ================================================================ */}
        {activeTool === 'password-strength' && (
          <div className="space-y-5">
            <div className="p-3 rounded-[2px] border border-[#BBF7D0] dark:border-[#166534] bg-[#F0FDF4] dark:bg-[#13251A] flex items-center gap-2 text-xs text-[#166534] dark:text-[#86EFAC]">
              <Lock className="w-4 h-4 shrink-0" />
              <span>Privacy guarantee: Evaluated 100% locally in browser memory. Your password is never transmitted or stored.</span>
            </div>

            <div className="space-y-2">
              <label htmlFor="pwd-strength-input" className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                Enter a password or passphrase to test
              </label>
              <div className="flex flex-col sm:flex-row gap-2.5">
                <div className="relative flex-1">
                  <input
                    id="pwd-strength-input"
                    type={showPasswordCheck ? 'text' : 'password'}
                    value={passwordInput}
                    onChange={(e) => setPasswordInput(e.target.value)}
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="Type or paste a password to analyze..."
                    className="w-full pr-10 pl-3.5 py-2.5 text-xs font-mono rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] placeholder-[#8C7A6B] focus:outline-none focus:border-[#76543B] dark:focus:border-[#C69A6D]"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPasswordCheck((v) => !v)}
                    aria-label={showPasswordCheck ? 'Hide password' : 'Show password'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#38291F] dark:hover:text-[#F5EFE4] cursor-pointer"
                  >
                    {showPasswordCheck ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
                <button
                  type="button"
                  onClick={() => setPasswordInput('')}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-xs font-medium text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#38291F] dark:hover:text-[#F5EFE4] cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Clear</span>
                </button>
              </div>
            </div>

            {passwordInput.length > 0 && (
              <div className="space-y-4">
                <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="text-[11px] uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
                        Strength Rating
                      </span>
                      <p className="font-display text-lg font-bold text-[#38291F] dark:text-[#F5EFE4]">
                        {passwordReport.tier}{' '}
                        <span className="font-mono text-sm font-normal text-[#6F5A4B] dark:text-[#B8A596]">
                          ({passwordReport.score}/100)
                        </span>
                      </p>
                    </div>
                    <div className="text-right">
                      <span className="text-[11px] uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
                        Estimated Entropy
                      </span>
                      <p className="font-mono text-sm font-bold text-[#38291F] dark:text-[#F5EFE4]">
                        ~{passwordReport.entropyBits} bits
                      </p>
                    </div>
                  </div>
                  <div className="w-full h-2 bg-[#E6D8C6] dark:bg-[#3D3027] rounded-[2px] overflow-hidden">
                    <div
                      className={`h-full transition-all duration-200 ${strengthBarColor}`}
                      style={{ width: `${passwordReport.score}%` }}
                    />
                  </div>
                  <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                    <strong className="text-[#38291F] dark:text-[#F5EFE4]">Brute-force resistance:</strong>{' '}
                    {passwordReport.crackResistanceLabel}
                  </p>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
                  {[
                    { label: `Length (${passwordReport.length})`, ok: passwordReport.length >= 12 },
                    { label: 'Lowercase', ok: passwordReport.hasLowercase },
                    { label: 'Uppercase', ok: passwordReport.hasUppercase },
                    { label: 'Numbers', ok: passwordReport.hasDigits },
                    { label: 'Symbols', ok: passwordReport.hasSymbols },
                    { label: `${passwordReport.uniqueChars} Unique`, ok: passwordReport.uniqueChars >= 8 },
                  ].map((item) => (
                    <div
                      key={item.label}
                      className="p-2.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] flex items-center gap-2 text-xs"
                    >
                      {item.ok ? (
                        <CheckCircle2 className="w-3.5 h-3.5 text-[#166534] dark:text-[#86EFAC] shrink-0" />
                      ) : (
                        <XCircle className="w-3.5 h-3.5 text-[#92400E] dark:text-[#FCD34D] shrink-0" />
                      )}
                      <span className="text-[#38291F] dark:text-[#F5EFE4] truncate">{item.label}</span>
                    </div>
                  ))}
                </div>

                {passwordReport.warnings.length > 0 && (
                  <div className="p-3.5 rounded-[2px] border border-[#F59E0B] dark:border-[#92400E] bg-[#FFFBEB] dark:bg-[#2A2012] space-y-1">
                    <p className="text-xs font-bold text-[#92400E] dark:text-[#FCD34D]">Detected Weaknesses</p>
                    <ul className="list-disc pl-5 text-xs text-[#78350F] dark:text-[#FDE68A] space-y-0.5">
                      {passwordReport.warnings.map((w, idx) => (
                        <li key={idx}>{w}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {passwordReport.suggestions.length > 0 && (
                  <div className="p-3.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] space-y-1">
                    <p className="text-xs font-bold text-[#38291F] dark:text-[#F5EFE4]">Recommendations</p>
                    <ul className="list-disc pl-5 text-xs text-[#6F5A4B] dark:text-[#B8A596] space-y-0.5">
                      {passwordReport.suggestions.map((s, idx) => (
                        <li key={idx}>{s}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* ================================================================ */}
        {/* 4. SECURE PASSWORD GENERATOR (100% CLIENT-SIDE CSPRNG)           */}
        {/* ================================================================ */}
        {activeTool === 'password-generator' && (
          <div className="space-y-5">
            <div className="p-3 rounded-[2px] border border-[#BBF7D0] dark:border-[#166534] bg-[#F0FDF4] dark:bg-[#13251A] flex items-center gap-2 text-xs text-[#166534] dark:text-[#86EFAC]">
              <Lock className="w-4 h-4 shrink-0" />
              <span>Generated locally using Web Crypto CSPRNG (window.crypto.getRandomValues) with unbiased rejection sampling. Never sent or stored.</span>
            </div>

            {genError && (
              <div className="p-3.5 rounded-[2px] border border-[#FCA5A5] dark:border-[#7F1D1D] bg-[#FEF2F2] dark:bg-[#2A1515] text-xs text-[#991B1B] dark:text-[#FCA5A5]">
                {genError}
              </div>
            )}

            <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511] space-y-3">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <p className="text-sm sm:text-base font-mono font-bold break-all text-[#38291F] dark:text-[#F5EFE4] select-all">
                  {generatedPassword}
                </p>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => copyText('gen-pwd', generatedPassword)}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] text-xs font-semibold hover:bg-[#5D422E] cursor-pointer"
                  >
                    {copiedKey === 'gen-pwd' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedKey === 'gen-pwd' ? 'Copied' : 'Copy'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleRegeneratePassword()}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4] hover:border-[#76543B] cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Regenerate</span>
                  </button>
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-[#6F5A4B] dark:text-[#B8A596]">
                <span>Strength: {generatedStrength.tier} ({generatedStrength.score}/100)</span>
                <span>~{generatedStrength.entropyBits} bits estimated entropy</span>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] space-y-2.5">
                <div className="flex items-center justify-between">
                  <label htmlFor="pwd-length-slider" className="text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                    Password Length
                  </label>
                  <span className="text-xs font-mono font-bold text-[#76543B] dark:text-[#C69A6D]">
                    {genOptions.length} characters
                  </span>
                </div>
                <input
                  id="pwd-length-slider"
                  type="range"
                  min={12}
                  max={64}
                  value={genOptions.length}
                  onChange={(e) => updateGenOption('length', Number(e.target.value))}
                  className="w-full accent-[#76543B] dark:accent-[#C69A6D] cursor-pointer"
                />
                <div className="flex justify-between text-[10px] font-mono text-[#6F5A4B] dark:text-[#B8A596]">
                  <span>12 (Min recommended)</span>
                  <span>32</span>
                  <span>64 (Max)</span>
                </div>
              </div>

              <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] space-y-2">
                <p className="text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4] mb-1">Character Sets</p>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  {(
                    [
                      ['uppercase', 'Uppercase (A–Z)'],
                      ['lowercase', 'Lowercase (a–z)'],
                      ['digits', 'Numbers (0–9)'],
                      ['symbols', 'Symbols (!@#$)'],
                    ] as const
                  ).map(([key, label]) => (
                    <label key={key} className="flex items-center gap-2 cursor-pointer text-[#38291F] dark:text-[#F5EFE4]">
                      <input
                        type="checkbox"
                        checked={genOptions[key]}
                        onChange={(e) => updateGenOption(key, e.target.checked)}
                        className="accent-[#76543B] dark:accent-[#C69A6D]"
                      />
                      <span>{label}</span>
                    </label>
                  ))}
                </div>
                <label className="flex items-center gap-2 pt-1.5 border-t border-[#E6D8C6] dark:border-[#3D3027] text-xs cursor-pointer text-[#6F5A4B] dark:text-[#B8A596]">
                  <input
                    type="checkbox"
                    checked={genOptions.excludeAmbiguous}
                    onChange={(e) => updateGenOption('excludeAmbiguous', e.target.checked)}
                    className="accent-[#76543B] dark:accent-[#C69A6D]"
                  />
                  <span>Exclude ambiguous characters (0, O, I, l, 1)</span>
                </label>
              </div>
            </div>

            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => {
                  setGenOptions(DEFAULT_GENERATOR_OPTS);
                  handleRegeneratePassword(DEFAULT_GENERATOR_OPTS);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-xs font-medium text-[#6F5A4B] dark:text-[#B8A596] hover:text-[#38291F] dark:hover:text-[#F5EFE4] cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Reset Defaults</span>
              </button>
            </div>
          </div>
        )}

        {/* ================================================================ */}
        {/* 5. SHA-256 / SHA-512 HASH GENERATOR                              */}
        {/* ================================================================ */}
        {activeTool === 'hash-generator' && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-1.5">
                {(['SHA-256', 'SHA-512'] as const).map((alg) => (
                  <button
                    key={alg}
                    type="button"
                    onClick={() => setHashAlgo(alg)}
                    className={`px-3.5 py-1.5 text-xs font-mono rounded-[2px] border cursor-pointer ${
                      hashAlgo === alg
                        ? 'border-[#76543B] dark:border-[#C69A6D] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] font-semibold'
                        : 'border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/60 dark:bg-[#1C1511] text-[#6F5A4B] dark:text-[#B8A596]'
                    }`}
                  >
                    {alg}
                  </button>
                ))}
              </div>
              <div className="flex items-center gap-3">
                <label className="inline-flex items-center gap-2 text-xs text-[#6F5A4B] dark:text-[#B8A596] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={hashUppercase}
                    onChange={(e) => setHashUppercase(e.target.checked)}
                    className="accent-[#76543B] dark:accent-[#C69A6D]"
                  />
                  <span>Uppercase hex</span>
                </label>
                <button
                  type="button"
                  onClick={() => {
                    setHashInput('');
                    setHashVerifyInput('');
                    setHashOutput('');
                    setHashError('');
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-xs font-medium text-[#6F5A4B] dark:text-[#B8A596] cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Reset</span>
                </button>
              </div>
            </div>

            <div className="space-y-2">
              <label htmlFor="hash-input-text" className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                Input text to hash
              </label>
              <textarea
                id="hash-input-text"
                rows={4}
                value={hashInput}
                onChange={(e) => setHashInput(e.target.value)}
                placeholder="Enter text, configuration snippets, or strings to generate a cryptographic digest..."
                className="w-full p-3 text-xs font-mono rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] placeholder-[#8C7A6B] focus:outline-none focus:border-[#76543B] dark:focus:border-[#C69A6D]"
              />
            </div>

            {hashError && (
              <div className="p-3 rounded-[2px] border border-[#FCA5A5] bg-[#FEF2F2] text-xs text-[#991B1B]">
                {hashError}
              </div>
            )}

            <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
                  {hashAlgo} Digest ({hashOutput ? `${hashOutput.length * 4}-bit / ${hashOutput.length} hex chars` : 'Waiting for input'})
                </span>
                <button
                  type="button"
                  disabled={!hashOutput}
                  onClick={() => copyText('sha-digest', hashOutput)}
                  className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#76543B] dark:text-[#C69A6D] disabled:opacity-40 cursor-pointer"
                >
                  {copiedKey === 'sha-digest' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedKey === 'sha-digest' ? 'Copied' : 'Copy Digest'}</span>
                </button>
              </div>
              <p className="text-xs font-mono break-all text-[#38291F] dark:text-[#F5EFE4] min-h-[1.25rem] select-all">
                {hashOutput || 'Enter input above to compute digest.'}
              </p>
            </div>

            <div className="space-y-2">
              <label htmlFor="hash-verify-input" className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                Verify against expected {hashAlgo} digest (optional)
              </label>
              <input
                id="hash-verify-input"
                type="text"
                value={hashVerifyInput}
                onChange={(e) => setHashVerifyInput(e.target.value)}
                placeholder="Paste expected hexadecimal hash to compare..."
                className="w-full px-3.5 py-2.5 text-xs font-mono rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] placeholder-[#8C7A6B] focus:outline-none focus:border-[#76543B] dark:focus:border-[#C69A6D]"
              />
              {hashComparison && hashComparison.state !== 'empty' && (
                <div
                  className={`p-3 rounded-[2px] border text-xs flex items-center gap-2 ${
                    hashComparison.state === 'match'
                      ? 'border-[#BBF7D0] dark:border-[#166534] bg-[#F0FDF4] dark:bg-[#13251A] text-[#166534] dark:text-[#86EFAC]'
                      : 'border-[#FCA5A5] dark:border-[#7F1D1D] bg-[#FEF2F2] dark:bg-[#2A1515] text-[#991B1B] dark:text-[#FCA5A5]'
                  }`}
                >
                  {hashComparison.state === 'match' ? (
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                  ) : (
                    <XCircle className="w-4 h-4 shrink-0" />
                  )}
                  <span>{hashComparison.message}</span>
                </div>
              )}
            </div>
          </div>
        )}

        {/* ================================================================ */}
        {/* 6. BASE64 ENCODER & DECODER                                      */}
        {/* ================================================================ */}
        {activeTool === 'base64' && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setB64Mode('encode')}
                  className={`px-3.5 py-1.5 text-xs font-semibold rounded-[2px] border cursor-pointer ${
                    b64Mode === 'encode'
                      ? 'border-[#76543B] dark:border-[#C69A6D] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511]'
                      : 'border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/60 dark:bg-[#1C1511] text-[#6F5A4B] dark:text-[#B8A596]'
                  }`}
                >
                  Encode (Text → Base64)
                </button>
                <button
                  type="button"
                  onClick={() => setB64Mode('decode')}
                  className={`px-3.5 py-1.5 text-xs font-semibold rounded-[2px] border cursor-pointer ${
                    b64Mode === 'decode'
                      ? 'border-[#76543B] dark:border-[#C69A6D] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511]'
                      : 'border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/60 dark:bg-[#1C1511] text-[#6F5A4B] dark:text-[#B8A596]'
                  }`}
                >
                  Decode (Base64 → Text)
                </button>
              </div>

              <div className="flex items-center gap-3">
                <label className="inline-flex items-center gap-2 text-xs text-[#6F5A4B] dark:text-[#B8A596] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={b64UrlSafe}
                    onChange={(e) => setB64UrlSafe(e.target.checked)}
                    className="accent-[#76543B] dark:accent-[#C69A6D]"
                  />
                  <span>URL-safe alphabet (- / _)</span>
                </label>
                <button
                  type="button"
                  onClick={() => {
                    if (!b64Output) return;
                    setB64Input(b64Output);
                    setB64Mode((m) => (m === 'encode' ? 'decode' : 'encode'));
                  }}
                  disabled={!b64Output}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-xs font-medium text-[#38291F] dark:text-[#F5EFE4] disabled:opacity-40 cursor-pointer"
                >
                  <ArrowLeftRight className="w-3.5 h-3.5" />
                  <span>Swap</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setB64Input('');
                    setB64Output('');
                    setB64Error('');
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-xs font-medium text-[#6F5A4B] dark:text-[#B8A596] cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Reset</span>
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="space-y-2">
                <label htmlFor="b64-input" className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                  {b64Mode === 'encode' ? 'Plain UTF-8 Text Input' : 'Base64 Input'}
                </label>
                <textarea
                  id="b64-input"
                  rows={6}
                  value={b64Input}
                  onChange={(e) => setB64Input(e.target.value)}
                  placeholder={
                    b64Mode === 'encode'
                      ? 'Enter plain text, JSON, or UTF-8 strings to encode...'
                      : 'Paste Base64 text (e.g. from an email header or JWT segment) to decode...'
                  }
                  className="w-full p-3 text-xs font-mono rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] placeholder-[#8C7A6B] focus:outline-none focus:border-[#76543B] dark:focus:border-[#C69A6D]"
                />
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                    {b64Mode === 'encode' ? 'Base64 Output' : 'Decoded UTF-8 Text'}
                  </span>
                  <button
                    type="button"
                    disabled={!b64Output}
                    onClick={() => copyText('b64-out', b64Output)}
                    className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#76543B] dark:text-[#C69A6D] disabled:opacity-40 cursor-pointer"
                  >
                    {copiedKey === 'b64-out' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedKey === 'b64-out' ? 'Copied' : 'Copy Output'}</span>
                  </button>
                </div>
                {b64Error ? (
                  <div className="p-3.5 rounded-[2px] border border-[#FCA5A5] dark:border-[#7F1D1D] bg-[#FEF2F2] dark:bg-[#2A1515] text-xs text-[#991B1B] dark:text-[#FCA5A5] min-h-[9rem]">
                    {b64Error}
                  </div>
                ) : (
                  <textarea
                    readOnly
                    rows={6}
                    value={b64Output}
                    placeholder="Result appears here..."
                    className="w-full p-3 text-xs font-mono rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/30 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] placeholder-[#8C7A6B]"
                  />
                )}
              </div>
            </div>
          </div>
        )}

        {/* ================================================================ */}
        {/* 7. DNS LOOKUP                                                    */}
        {/* ================================================================ */}
        {activeTool === 'dns-lookup' && (
          <div className="space-y-5">
            <form onSubmit={handleDnsLookup} className="space-y-3">
              <label htmlFor="dns-domain-input" className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                Public domain name to resolve DNS records (A, AAAA, MX, TXT, NS, CNAME, CAA, DMARC)
              </label>
              <div className="flex flex-col sm:flex-row gap-2.5">
                <input
                  id="dns-domain-input"
                  type="text"
                  value={dnsInput}
                  onChange={(e) => setDnsInput(e.target.value)}
                  placeholder="example.com"
                  className="flex-1 px-3.5 py-2.5 text-xs font-mono rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] placeholder-[#8C7A6B] focus:outline-none focus:border-[#76543B] dark:focus:border-[#C69A6D]"
                />
                <button
                  type="submit"
                  disabled={dnsLoading}
                  className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] text-xs font-semibold hover:bg-[#5D422E] transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
                >
                  {dnsLoading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>{dnsLoading ? 'Querying DNS...' : 'Lookup DNS'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setDnsInput('');
                    setDnsError('');
                    setDnsResult(null);
                  }}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-xs font-medium text-[#6F5A4B] dark:text-[#B8A596] cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Reset</span>
                </button>
              </div>
            </form>

            {dnsError && (
              <div className="p-3.5 rounded-[2px] border border-[#FCA5A5] dark:border-[#7F1D1D] bg-[#FEF2F2] dark:bg-[#2A1515] text-xs text-[#991B1B] dark:text-[#FCA5A5]">
                {dnsError}
              </div>
            )}

            {dnsResult && (
              <div className="space-y-4">
                {dnsResult.privateIpWarning && (
                  <div className="p-3.5 rounded-[2px] border border-[#FCA5A5] dark:border-[#7F1D1D] bg-[#FEF2F2] dark:bg-[#2A1515] flex items-center gap-2 text-xs text-[#991B1B] dark:text-[#FCA5A5]">
                    <AlertTriangle className="w-4 h-4 shrink-0" />
                    <span>One or more A/AAAA records resolve to a private, loopback, or reserved IP range.</span>
                  </div>
                )}

                <div className="p-4 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <p className="font-mono text-sm font-bold text-[#38291F] dark:text-[#F5EFE4]">
                      {dnsResult.domain}
                    </p>
                    <p className="text-[11px] text-[#6F5A4B] dark:text-[#B8A596] mt-0.5">
                      {dnsResult.totalRecordsCount} active record{dnsResult.totalRecordsCount === 1 ? '' : 's'} retrieved ·{' '}
                      SPF: {dnsResult.hasSpf ? 'Present' : 'Not found'} · DMARC: {dnsResult.hasDmarc ? 'Present' : 'Not found'}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText('dns-json', JSON.stringify(dnsResult, null, 2))}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-[11px] font-semibold text-[#76543B] dark:text-[#C69A6D] cursor-pointer"
                  >
                    {copiedKey === 'dns-json' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copiedKey === 'dns-json' ? 'Copied' : 'Copy JSON'}</span>
                  </button>
                </div>

                {dnsResult.notes.length > 0 && (
                  <ul className="p-3.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] list-disc pl-6 space-y-1 text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                    {dnsResult.notes.map((n, idx) => (
                      <li key={idx}>{n}</li>
                    ))}
                  </ul>
                )}

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                  {[
                    { type: 'A (IPv4)', items: dnsResult.records.A },
                    { type: 'AAAA (IPv6)', items: dnsResult.records.AAAA },
                    {
                      type: 'MX (Mail Exchangers)',
                      items: dnsResult.records.MX.map((m) => `Priority ${m.priority} → ${m.exchange}`),
                    },
                    { type: 'NS (Name Servers)', items: dnsResult.records.NS },
                    { type: 'CNAME (Aliases)', items: dnsResult.records.CNAME },
                    {
                      type: 'CAA (Certificate Authorities)',
                      items: dnsResult.records.CAA.map(
                        (c) =>
                          `critical=${c.critical} ${c.issue ? `issue="${c.issue}"` : ''} ${
                            c.issuewild ? `issuewild="${c.issuewild}"` : ''
                          } ${c.iodef ? `iodef="${c.iodef}"` : ''}`.trim()
                      ),
                    },
                  ].map((group) => (
                    <div
                      key={group.type}
                      className="p-3.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] space-y-1.5"
                    >
                      <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#76543B] dark:text-[#C69A6D]">
                        {group.type}
                      </h3>
                      {group.items.length === 0 ? (
                        <p className="text-xs text-[#8C7A6B] italic">None returned</p>
                      ) : (
                        <ul className="space-y-1 text-xs font-mono text-[#38291F] dark:text-[#F5EFE4] break-all">
                          {group.items.map((item, idx) => (
                            <li key={idx}>{item}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  ))}
                </div>

                {/* TXT & DMARC */}
                <div className="p-3.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] space-y-2">
                  <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#76543B] dark:text-[#C69A6D]">
                    TXT & Email Authentication Records
                  </h3>
                  {dnsResult.dmarcRecord && (
                    <div className="p-2.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#261D17] text-xs font-mono break-all">
                      <span className="font-bold text-[#76543B] dark:text-[#C69A6D]">_dmarc: </span>
                      {dnsResult.dmarcRecord}
                    </div>
                  )}
                  {dnsResult.records.TXT.length === 0 ? (
                    <p className="text-xs text-[#8C7A6B] italic">No TXT records returned</p>
                  ) : (
                    <ul className="space-y-1.5 text-xs font-mono text-[#38291F] dark:text-[#F5EFE4] break-all">
                      {dnsResult.records.TXT.map((txt, idx) => (
                        <li
                          key={idx}
                          className="p-2 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/30 dark:bg-[#261D17]"
                        >
                          {txt}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {/* ================================================================ */}
        {/* 8. IP AND DOMAIN REPUTATION CHECKER                              */}
        {/* ================================================================ */}
        {activeTool === 'reputation' && (
          <div className="space-y-5">
            <form onSubmit={handleReputationCheck} className="space-y-3">
              <label htmlFor="rep-target-input" className="block text-xs font-semibold text-[#38291F] dark:text-[#F5EFE4]">
                Enter a public IPv4/IPv6 address or domain name to query configured threat intelligence feeds
              </label>
              <div className="flex flex-col sm:flex-row gap-2.5">
                <input
                  id="rep-target-input"
                  type="text"
                  value={repInput}
                  onChange={(e) => setRepInput(e.target.value)}
                  placeholder="93.184.216.34 or example.com"
                  className="flex-1 px-3.5 py-2.5 text-xs font-mono rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511] text-[#38291F] dark:text-[#F5EFE4] placeholder-[#8C7A6B] focus:outline-none focus:border-[#76543B] dark:focus:border-[#C69A6D]"
                />
                <button
                  type="submit"
                  disabled={repLoading}
                  className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-[2px] bg-[#76543B] dark:bg-[#C69A6D] text-[#FFFCF6] dark:text-[#1C1511] text-xs font-semibold hover:bg-[#5D422E] transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
                >
                  {repLoading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>{repLoading ? 'Checking Feeds...' : 'Check Reputation'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setRepInput('');
                    setRepError('');
                    setRepResult(null);
                  }}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] text-xs font-medium text-[#6F5A4B] dark:text-[#B8A596] cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Reset</span>
                </button>
              </div>
            </form>

            {repError && (
              <div className="p-3.5 rounded-[2px] border border-[#FCA5A5] dark:border-[#7F1D1D] bg-[#FEF2F2] dark:bg-[#2A1515] text-xs text-[#991B1B] dark:text-[#FCA5A5]">
                {repError}
              </div>
            )}

            {repResult && (
              <div className="space-y-4">
                <div
                  className={`p-4 rounded-[2px] border space-y-2 ${
                    repResult.verdict === 'flagged'
                      ? 'border-[#FCA5A5] dark:border-[#7F1D1D] bg-[#FEF2F2] dark:bg-[#2A1515]'
                      : repResult.verdict === 'suspicious'
                      ? 'border-[#F59E0B] dark:border-[#92400E] bg-[#FFFBEB] dark:bg-[#2A2012]'
                      : repResult.verdict === 'clean'
                      ? 'border-[#BBF7D0] dark:border-[#166534] bg-[#F0FDF4] dark:bg-[#13251A]'
                      : 'border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/50 dark:bg-[#1C1511]'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="text-[11px] font-mono uppercase tracking-wider text-[#6F5A4B] dark:text-[#B8A596]">
                        {repResult.targetType === 'ip' ? 'IP Address Reputation' : 'Domain Reputation'}
                      </span>
                      <h3 className="font-display text-base font-bold text-[#38291F] dark:text-[#F5EFE4]">
                        {repResult.verdictLabel} — <span className="font-mono">{repResult.normalizedTarget}</span>
                      </h3>
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        copyText(
                          'rep-summary',
                          `${repResult.normalizedTarget}: ${repResult.verdictLabel}\n${repResult.summary}\n` +
                            repResult.providers.map((p) => `${p.name}: ${p.status} - ${p.details}`).join('\n')
                        )
                      }
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#261D17] text-[11px] font-semibold text-[#76543B] dark:text-[#C69A6D] cursor-pointer"
                    >
                      {copiedKey === 'rep-summary' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      <span>{copiedKey === 'rep-summary' ? 'Copied' : 'Copy Summary'}</span>
                    </button>
                  </div>
                  <p className="text-xs text-[#38291F] dark:text-[#F5EFE4]">{repResult.summary}</p>
                  <div className="flex flex-wrap gap-4 text-[11px] font-mono text-[#6F5A4B] dark:text-[#B8A596]">
                    <span>Resolved IP(s): {repResult.resolvedIps.join(', ') || 'None'}</span>
                    {repResult.domainAgeDays !== undefined && (
                      <span>
                        Registered ~{repResult.domainAgeDays} days ago
                        {repResult.registrationDate ? ` (${repResult.registrationDate.slice(0, 10)})` : ''}
                      </span>
                    )}
                    <span>Active Feeds Checked: {repResult.checkedProvidersCount}</span>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {repResult.providers.map((prov) => {
                    const statusClass =
                      prov.status === 'malicious'
                        ? 'border-[#FCA5A5] text-[#991B1B] dark:text-[#FCA5A5] bg-[#FEF2F2] dark:bg-[#2A1515]'
                        : prov.status === 'suspicious'
                        ? 'border-[#F59E0B] text-[#92400E] dark:text-[#FCD34D] bg-[#FFFBEB] dark:bg-[#2A2012]'
                        : prov.status === 'clean'
                        ? 'border-[#BBF7D0] text-[#166534] dark:text-[#86EFAC] bg-[#F0FDF4] dark:bg-[#13251A]'
                        : 'border-[#E6D8C6] dark:border-[#3D3027] text-[#6F5A4B] dark:text-[#B8A596] bg-[#F5EFE4] dark:bg-[#261D17]';

                    return (
                      <div
                        key={prov.provider}
                        className="p-3.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#FFFCF6] dark:bg-[#1C1511] space-y-1.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-bold text-[#38291F] dark:text-[#F5EFE4]">
                            {prov.name}
                          </span>
                          <span className={`text-[10px] font-mono uppercase px-2 py-0.5 rounded-[2px] border ${statusClass}`}>
                            {prov.status}
                          </span>
                        </div>
                        {prov.threatType && (
                          <p className="text-[11px] font-semibold text-[#991B1B] dark:text-[#FCA5A5]">
                            Category: {prov.threatType}
                          </p>
                        )}
                        <p className="text-xs text-[#6F5A4B] dark:text-[#B8A596]">{prov.details}</p>
                      </div>
                    );
                  })}
                </div>

                {repResult.limitations.length > 0 && (
                  <div className="p-3.5 rounded-[2px] border border-[#E6D8C6] dark:border-[#3D3027] bg-[#F5EFE4]/40 dark:bg-[#1C1511] flex items-start gap-2 text-xs text-[#6F5A4B] dark:text-[#B8A596]">
                    <Info className="w-4 h-4 shrink-0 mt-0.5 text-[#76543B] dark:text-[#C69A6D]" />
                    <ul className="space-y-0.5">
                      {repResult.limitations.map((lim, idx) => (
                        <li key={idx}>{lim}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
};
