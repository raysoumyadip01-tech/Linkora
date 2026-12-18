// 100% Client-Side Cybersecurity Tools Utilities
// Note: Password tools and cryptographic/encoding helpers execute exclusively in memory
// and NEVER transmit or persist user secrets over the network.

export interface DecodedQueryParam {
  key: string;
  rawValue: string;
  decodedValue: string;
  isTracking: boolean;
  isRedirectTarget: boolean;
  nestedUrl?: string;
}

export interface DecodedUrlReport {
  valid: boolean;
  error?: string;
  rawInput: string;
  assumedScheme: boolean;
  protocol: string;
  isDangerousScheme: boolean;
  hostname: string;
  port: string;
  username: string;
  pathname: string;
  decodedPathname: string;
  hash: string;
  decodedFullUrl: string;
  cleanUrlWithoutTracking: string;
  queryParams: DecodedQueryParam[];
  trackingCount: number;
  warnings: string[];
}

const TRACKING_PARAM_KEYS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'utm_id',
  'fbclid',
  'gclid',
  'gclsrc',
  'dclid',
  'msclkid',
  'twclid',
  'li_fat_id',
  'mc_cid',
  'mc_eid',
  'igshid',
  'igsh',
  'si',
  'ref',
  'ref_src',
  '_hsenc',
  '_hsmi',
  'mkt_tok',
  'yclid',
  'vero_id',
]);

const REDIRECT_PARAM_KEYS = new Set([
  'url',
  'u',
  'target',
  'dest',
  'destination',
  'redirect',
  'redirect_uri',
  'redirect_url',
  'return',
  'return_to',
  'returnto',
  'next',
  'continue',
  'goto',
  'link',
  'r',
  'to',
  'out',
]);

const DANGEROUS_SCHEMES = new Set(['javascript:', 'data:', 'vbscript:', 'file:']);

function safePercentDecode(value: string, maxPasses = 2): string {
  let current = value;
  for (let i = 0; i < maxPasses; i++) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

function isIpv4OrIpv6Host(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '');
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)) return true;
  if (clean.includes(':')) return true;
  return false;
}

export function decodeAndInspectUrl(rawInput: string): DecodedUrlReport {
  const trimmed = (rawInput || '').trim().replace(/[\x00-\x1F\x7F]/g, '');
  if (!trimmed) {
    return {
      valid: false,
      error: 'Paste a URL or link to decode and inspect.',
      rawInput,
      assumedScheme: false,
      protocol: '',
      isDangerousScheme: false,
      hostname: '',
      port: '',
      username: '',
      pathname: '',
      decodedPathname: '',
      hash: '',
      decodedFullUrl: '',
      cleanUrlWithoutTracking: '',
      queryParams: [],
      trackingCount: 0,
      warnings: [],
    };
  }

  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  const explicitScheme = schemeMatch ? `${schemeMatch[1].toLowerCase()}:` : '';

  if (explicitScheme && DANGEROUS_SCHEMES.has(explicitScheme)) {
    return {
      valid: true,
      rawInput: trimmed,
      assumedScheme: false,
      protocol: explicitScheme,
      isDangerousScheme: true,
      hostname: '(non-network URI)',
      port: '',
      username: '',
      pathname: safePercentDecode(trimmed.slice(explicitScheme.length)),
      decodedPathname: safePercentDecode(trimmed.slice(explicitScheme.length)),
      hash: '',
      decodedFullUrl: safePercentDecode(trimmed),
      cleanUrlWithoutTracking: '',
      queryParams: [],
      trackingCount: 0,
      warnings: [
        `Dangerous "${explicitScheme}" link scheme detected. Links like this can execute code or spoof content locally and should never be opened.`,
      ],
    };
  }

  let assumedScheme = false;
  let candidate = trimmed;
  if (!schemeMatch) {
    candidate = `https://${trimmed}`;
    assumedScheme = true;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      valid: false,
      error: 'The input could not be parsed as a valid URL. Check for missing hostnames or malformed syntax.',
      rawInput: trimmed,
      assumedScheme,
      protocol: explicitScheme,
      isDangerousScheme: false,
      hostname: '',
      port: '',
      username: '',
      pathname: '',
      decodedPathname: '',
      hash: '',
      decodedFullUrl: '',
      cleanUrlWithoutTracking: '',
      queryParams: [],
      trackingCount: 0,
      warnings: [],
    };
  }

  const warnings: string[] = [];
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    warnings.push(`Unusual scheme "${parsed.protocol}" detected instead of standard HTTP/HTTPS.`);
  }
  if (parsed.protocol === 'http:') {
    warnings.push('Uses unencrypted HTTP rather than HTTPS.');
  }
  if (parsed.username || parsed.password || trimmed.includes('@')) {
    warnings.push(
      'Contains an "@" sign before the real domain — a common trick to disguise the actual destination host.'
    );
  }
  const hostname = parsed.hostname.toLowerCase();
  if (hostname.includes('xn--')) {
    warnings.push('Hostname contains Punycode ("xn--"), which can indicate an Internationalized Domain Name lookalike.');
  }
  if (isIpv4OrIpv6Host(hostname)) {
    warnings.push('Destination uses a raw IP address instead of a recognizable domain name.');
  }

  const queryParams: DecodedQueryParam[] = [];
  const cleanUrlObj = new URL(parsed.toString());
  let trackingCount = 0;

  for (const [key, rawValue] of parsed.searchParams.entries()) {
    const keyLower = key.toLowerCase();
    const isTracking = TRACKING_PARAM_KEYS.has(keyLower) || keyLower.startsWith('utm_');
    const decodedValue = safePercentDecode(rawValue, 2);
    const looksLikeUrl = /^https?:\/\//i.test(decodedValue);
    const isRedirectTarget = REDIRECT_PARAM_KEYS.has(keyLower) || looksLikeUrl;

    if (isTracking) {
      trackingCount++;
      cleanUrlObj.searchParams.delete(key);
    }

    if (isRedirectTarget && looksLikeUrl) {
      warnings.push(`Parameter "${key}" contains an embedded redirect destination: ${decodedValue}`);
    }

    queryParams.push({
      key,
      rawValue,
      decodedValue,
      isTracking,
      isRedirectTarget,
      nestedUrl: looksLikeUrl ? decodedValue : undefined,
    });
  }

  if (/%25[0-9a-f]{2}/i.test(trimmed)) {
    warnings.push('Contains double percent-encoding (%25xx), which is sometimes used to obfuscate suspicious links.');
  }
  if (trimmed.length > 220) {
    warnings.push('Unusually long URL (>220 characters), often used to push the real domain out of view.');
  }

  const decodedPathname = safePercentDecode(parsed.pathname);
  const decodedSearch = queryParams.length > 0
    ? '?' + queryParams.map((p) => `${safePercentDecode(p.key)}=${p.decodedValue}`).join('&')
    : '';
  const decodedHash = safePercentDecode(parsed.hash);
  const decodedFullUrl = `${parsed.protocol}//${parsed.host}${decodedPathname}${decodedSearch}${decodedHash}`;

  return {
    valid: true,
    rawInput: trimmed,
    assumedScheme,
    protocol: parsed.protocol,
    isDangerousScheme: false,
    hostname,
    port: parsed.port,
    username: parsed.username,
    pathname: parsed.pathname,
    decodedPathname,
    hash: parsed.hash,
    decodedFullUrl,
    cleanUrlWithoutTracking: cleanUrlObj.toString(),
    queryParams,
    trackingCount,
    warnings,
  };
}

// ============================================================================
// Tool 3: Password Strength Checker (100% Client-Side, Never Transmitted/Stored)
// ============================================================================

export type PasswordStrengthTier = 'Very Weak' | 'Weak' | 'Moderate' | 'Strong' | 'Very Strong';

export interface PasswordStrengthReport {
  score: number; // 0 to 100
  tier: PasswordStrengthTier;
  entropyBits: number;
  length: number;
  hasLowercase: boolean;
  hasUppercase: boolean;
  hasDigits: boolean;
  hasSymbols: boolean;
  uniqueChars: number;
  crackResistanceLabel: string;
  warnings: string[];
  suggestions: string[];
}

const COMMON_WEAK_BASES = new Set([
  'password',
  'passw0rd',
  '123456',
  '12345678',
  '123456789',
  'qwerty',
  'qwertyuiop',
  'abc123',
  'letmein',
  'admin',
  'administrator',
  'welcome',
  'iloveyou',
  'monkey',
  'dragon',
  'baseball',
  'football',
  'sunshine',
  'princess',
  'shadow',
  'master',
  'trustno1',
  'p@ssword',
  'changeme',
  'default',
  'login',
  'linkora',
]);

function normalizeLeetspeak(text: string): string {
  return text
    .toLowerCase()
    .replace(/@/g, 'a')
    .replace(/0/g, 'o')
    .replace(/1/g, 'i')
    .replace(/!/g, 'i')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/\$/g, 's')
    .replace(/7/g, 't');
}

function hasSequentialChars(password: string, minRun = 4): boolean {
  const lower = password.toLowerCase();
  let ascRun = 1;
  let descRun = 1;
  for (let i = 1; i < lower.length; i++) {
    const prev = lower.charCodeAt(i - 1);
    const curr = lower.charCodeAt(i);
    const isAlnumPrev = /[a-z0-9]/.test(lower[i - 1]);
    const isAlnumCurr = /[a-z0-9]/.test(lower[i]);
    if (isAlnumPrev && isAlnumCurr && curr === prev + 1) {
      ascRun++;
      descRun = 1;
    } else if (isAlnumPrev && isAlnumCurr && curr === prev - 1) {
      descRun++;
      ascRun = 1;
    } else {
      ascRun = 1;
      descRun = 1;
    }
    if (ascRun >= minRun || descRun >= minRun) return true;
  }
  return false;
}

const KEYBOARD_PATTERNS = ['qwerty', 'asdfgh', 'zxcvbn', 'qazwsx', '1qaz2wsx'];

export function evaluatePasswordStrength(password: string): PasswordStrengthReport {
  const len = password.length;
  const hasLowercase = /[a-z]/.test(password);
  const hasUppercase = /[A-Z]/.test(password);
  const hasDigits = /\d/.test(password);
  const hasSymbols = /[^A-Za-z0-9]/.test(password);
  const uniqueChars = new Set(password).size;

  if (len === 0) {
    return {
      score: 0,
      tier: 'Very Weak',
      entropyBits: 0,
      length: 0,
      hasLowercase: false,
      hasUppercase: false,
      hasDigits: false,
      hasSymbols: false,
      uniqueChars: 0,
      crackResistanceLabel: 'Not evaluated',
      warnings: [],
      suggestions: ['Enter a password to evaluate its strength locally on your device.'],
    };
  }

  let poolSize = 0;
  if (hasLowercase) poolSize += 26;
  if (hasUppercase) poolSize += 26;
  if (hasDigits) poolSize += 10;
  if (hasSymbols) poolSize += 32;
  if (poolSize === 0) poolSize = 26;

  // Estimate effective length penalized by repetition
  const diversityFactor = Math.min(1, Math.max(0.35, uniqueChars / Math.min(len, 16)));
  let entropyBits = Math.round(len * Math.log2(poolSize) * diversityFactor);

  const warnings: string[] = [];
  const suggestions: string[] = [];

  const lower = password.toLowerCase();
  const leetNorm = normalizeLeetspeak(password).replace(/[^a-z0-9]/g, '');
  const strippedAlpha = leetNorm.replace(/\d+$/, '');

  let penalty = 0;

  if (COMMON_WEAK_BASES.has(lower) || COMMON_WEAK_BASES.has(leetNorm) || COMMON_WEAK_BASES.has(strippedAlpha)) {
    warnings.push('Matches or is directly based on a widely leaked common password.');
    penalty += 42;
    entropyBits = Math.min(entropyBits, 18);
  }

  if (/(.)\1{2,}/.test(password)) {
    warnings.push('Contains 3 or more repeated characters in a row (e.g., "aaa" or "111").');
    penalty += 14;
  }

  if (hasSequentialChars(password, 4)) {
    warnings.push('Contains predictable sequential characters (such as "1234" or "abcd").');
    penalty += 16;
  }

  if (KEYBOARD_PATTERNS.some((pat) => lower.includes(pat))) {
    warnings.push('Contains a common keyboard row pattern (such as "qwerty" or "asdfgh").');
    penalty += 16;
  }

  if (/(?:19[5-9]\d|20[0-3]\d)/.test(password) && len < 14) {
    warnings.push('Short password includes a 4-digit year, which attackers commonly test early.');
    penalty += 8;
  }

  if (len < 8) {
    warnings.push('Shorter than 8 characters — vulnerable to rapid offline guessing.');
    suggestions.push('Increase length to at least 12–16 characters (or a 4+ word passphrase).');
  } else if (len < 12) {
    suggestions.push('Aim for at least 12–16 characters for important email, banking, or cloud accounts.');
  }

  if (!hasUppercase) suggestions.push('Add uppercase letters.');
  if (!hasLowercase) suggestions.push('Add lowercase letters.');
  if (!hasDigits) suggestions.push('Include numbers that are not dates or sequences.');
  if (!hasSymbols) suggestions.push('Include symbols (e.g., !, #, %, &) or separate random words.');
  if (uniqueChars < Math.min(len, 6)) {
    suggestions.push('Avoid reusing the same characters repeatedly.');
  }

  const classCount = [hasLowercase, hasUppercase, hasDigits, hasSymbols].filter(Boolean).length;

  // Base score from entropy + length + diversity
  let rawScore = Math.min(72, Math.round((entropyBits / 95) * 72));
  rawScore += Math.min(18, len >= 16 ? 18 : len >= 12 ? 12 : len >= 8 ? 6 : 0);
  rawScore += classCount * 2.5;
  const score = Math.max(2, Math.min(100, Math.round(rawScore - penalty)));

  let tier: PasswordStrengthTier;
  let crackResistanceLabel: string;
  if (score < 25 || entropyBits < 28) {
    tier = 'Very Weak';
    crackResistanceLabel = 'Instantly to minutes against automated offline attacks';
  } else if (score < 45 || entropyBits < 42) {
    tier = 'Weak';
    crackResistanceLabel = 'Hours to days against dedicated GPU cracking hardware';
  } else if (score < 68 || entropyBits < 60) {
    tier = 'Moderate';
    crackResistanceLabel = 'Months to years against typical brute-force attempts';
  } else if (score < 86 || entropyBits < 78) {
    tier = 'Strong';
    crackResistanceLabel = 'Centuries against practical brute-force guessing';
  } else {
    tier = 'Very Strong';
    crackResistanceLabel = 'Effectively infeasible to brute-force with modern hardware';
  }

  if (suggestions.length === 0 && warnings.length === 0) {
    suggestions.push('Use a unique password for every account and pair it with multi-factor authentication.');
  }

  return {
    score,
    tier,
    entropyBits,
    length: len,
    hasLowercase,
    hasUppercase,
    hasDigits,
    hasSymbols,
    uniqueChars,
    crackResistanceLabel,
    warnings,
    suggestions,
  };
}

// ============================================================================
// Tool 4: Secure Password Generator (Client-Side CSPRNG Only)
// ============================================================================

export interface PasswordGeneratorOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

const CHARSETS = {
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{}:;,.?/',
};

const AMBIGUOUS_CHARS = new Set(['0', 'O', 'o', 'I', 'l', '1', '|']);

function getCsprngIndex(maxExclusive: number): number {
  if (maxExclusive <= 0) {
    throw new Error('Character pool must be non-empty.');
  }
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
    throw new Error('Cryptographically secure random generation (Web Crypto API) is unavailable in this environment.');
  }

  // Rejection sampling with Uint32 to guarantee zero modulo bias
  const maxUint32 = 0x100000000;
  const limit = Math.floor(maxUint32 / maxExclusive) * maxExclusive;
  const buf = new Uint32Array(1);
  while (true) {
    cryptoObj.getRandomValues(buf);
    if (buf[0] < limit) {
      return buf[0] % maxExclusive;
    }
  }
}

export function generateSecurePassword(options: PasswordGeneratorOptions): string {
  const length = Math.max(8, Math.min(64, Math.floor(options.length || 16)));
  const filterSet = (chars: string) =>
    options.excludeAmbiguous
      ? Array.from(chars)
          .filter((c) => !AMBIGUOUS_CHARS.has(c))
          .join('')
      : chars;

  const activeGroups: string[] = [];
  if (options.uppercase) activeGroups.push(filterSet(CHARSETS.uppercase));
  if (options.lowercase) activeGroups.push(filterSet(CHARSETS.lowercase));
  if (options.digits) activeGroups.push(filterSet(CHARSETS.digits));
  if (options.symbols) activeGroups.push(filterSet(CHARSETS.symbols));

  const nonEmptyGroups = activeGroups.filter((g) => g.length > 0);
  if (nonEmptyGroups.length === 0) {
    throw new Error('Select at least one character type (uppercase, lowercase, numbers, or symbols).');
  }

  const combinedPool = nonEmptyGroups.join('');
  const resultChars: string[] = [];

  // Guarantee at least one character from each enabled character class
  for (const group of nonEmptyGroups) {
    if (resultChars.length < length) {
      resultChars.push(group[getCsprngIndex(group.length)]);
    }
  }

  while (resultChars.length < length) {
    resultChars.push(combinedPool[getCsprngIndex(combinedPool.length)]);
  }

  // Fisher-Yates shuffle using CSPRNG
  for (let i = resultChars.length - 1; i > 0; i--) {
    const j = getCsprngIndex(i + 1);
    const tmp = resultChars[i];
    resultChars[i] = resultChars[j];
    resultChars[j] = tmp;
  }

  return resultChars.join('');
}

// ============================================================================
// Tool 5: SHA-256 / SHA-512 Hash Generator (Client-Side Web Crypto Subtle)
// ============================================================================

export type HashAlgorithm = 'SHA-256' | 'SHA-512';

export async function computeShaHash(
  input: string,
  algorithm: HashAlgorithm,
  uppercase = false
): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto SubtleCrypto API is unavailable in this browser context.');
  }
  const encoded = new TextEncoder().encode(input);
  const digestBuffer = await subtle.digest(algorithm, encoded);
  const bytes = new Uint8Array(digestBuffer);
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return uppercase ? hex.toUpperCase() : hex;
}

export function compareHashDigests(
  computedHex: string,
  expectedInput: string
): { state: 'empty' | 'invalid_format' | 'match' | 'mismatch'; message: string } {
  const cleaned = expectedInput.trim().replace(/^0x/i, '').replace(/\s+/g, '');
  if (!cleaned) {
    return { state: 'empty', message: '' };
  }
  if (!/^[a-fA-F0-9]+$/.test(cleaned)) {
    return {
      state: 'invalid_format',
      message: 'Comparison value contains non-hexadecimal characters.',
    };
  }
  if (cleaned.length !== computedHex.length) {
    return {
      state: 'mismatch',
      message: `Length mismatch (expected ${computedHex.length} hex characters for this algorithm, entered ${cleaned.length}).`,
    };
  }
  if (cleaned.toLowerCase() === computedHex.toLowerCase()) {
    return {
      state: 'match',
      message: 'Exact cryptographic digest match.',
    };
  }
  return {
    state: 'mismatch',
    message: 'Digests do not match — the input differs from the expected hash.',
  };
}

// ============================================================================
// Tool 6: Base64 Encoder and Decoder (UTF-8 Safe + URL-Safe Option)
// ============================================================================

export function encodeBase64Utf8(input: string, urlSafe = false): string {
  const bytes = new TextEncoder().encode(input);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  const standard = btoa(binary);
  if (!urlSafe) return standard;
  return standard.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function decodeBase64Utf8(encoded: string, urlSafe = false): string {
  const stripped = encoded.replace(/\s+/g, '');
  if (!stripped) return '';

  let normalized = stripped;
  if (urlSafe) {
    if (!/^[A-Za-z0-9_-]*={0,2}$/.test(normalized)) {
      throw new Error('Input contains invalid URL-safe Base64 characters.');
    }
    normalized = normalized.replace(/-/g, '+').replace(/_/g, '/');
  } else {
    // Also gracefully allow standard validation
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) {
      throw new Error('Input contains invalid Base64 characters (only A–Z, a–z, 0–9, +, /, and = padding are valid).');
    }
  }

  const remainder = normalized.length % 4;
  if (remainder === 1) {
    throw new Error('Invalid Base64 length — incomplete character group.');
  }
  if (remainder === 2) {
    normalized += '==';
  } else if (remainder === 3) {
    normalized += '=';
  }

  let binary: string;
  try {
    binary = atob(normalized);
  } catch {
    throw new Error('Malformed Base64 string could not be decoded.');
  }

  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new Error('Decoded bytes are not valid UTF-8 text (the payload may be binary data).');
  }
}
