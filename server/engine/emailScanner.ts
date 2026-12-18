import crypto from 'node:crypto';
import type { ProviderFinding, ScanResultPayload, SecurityCheckItem } from '../types/index.ts';
import { scanUrl } from './urlScanner.ts';
import { evaluateRisk } from './riskEngine.ts';
import { analyzeEmailLanguage, generateConsumerExplanation } from './geminiExplainer.ts';

const URGENCY_TRIGGERS = [
  'suspended within 24 hours', 'immediate action required', 'account has been suspended',
  'unauthorized transaction', 'security alert', 'confirm your password',
  'verify your identity immediately', 'wire transfer', 'crypto payment',
  'gift card', 'package delivery failed', 'law enforcement notice',
  'legal action', 'final warning', 'irs refund', 'tax refund',
  'your apple id has been locked', 'unusual activity detected',
  'verify your account', 'account will be closed', 'urgent response required',
];

const DANGEROUS_EXTENSIONS = [
  '.exe', '.scr', '.vbs', '.js', '.bat', '.cmd', '.pif',
  '.hta', '.iso', '.img', '.jar', '.apk', '.wsf', '.cpl', '.msi', '.ps1',
];

export interface ParsedEmailData {
  from?: string;
  replyTo?: string;
  subject?: string;
  date?: string;
  body: string;
  headers: Record<string, string>;
  isRawEml: boolean;
  attachments?: Array<{ filename: string; sizeBytes?: number; mimeType?: string }>;
}

export function parseEmailContent(rawText: string, isEml = false): ParsedEmailData {
  const headers: Record<string, string> = {};
  let body = rawText;
  let from = '';
  let replyTo = '';
  let subject = '';
  let date = '';
  const attachments: Array<{ filename: string; sizeBytes?: number; mimeType?: string }> = [];

  if (isEml || /^(From|Received|Return-Path|Authentication-Results):/im.test(rawText.slice(0, 500))) {
    const headerEndIndex = rawText.search(/\r?\n\r?\n/);
    if (headerEndIndex !== -1) {
      const headerBlock = rawText.slice(0, headerEndIndex);
      body = rawText.slice(headerEndIndex).trim();

      const rawLines = headerBlock.split(/\r?\n/);
      let currentHeader = '';
      for (const line of rawLines) {
        if (/^\s+/.test(line) && currentHeader) {
          headers[currentHeader] += ' ' + line.trim();
        } else {
          const match = line.match(/^([\w-]+):\s*(.*)$/);
          if (match) {
            currentHeader = match[1].toLowerCase();
            headers[currentHeader] = headers[currentHeader]
              ? `${headers[currentHeader]} ; ${match[2].trim()}`
              : match[2].trim();
          }
        }
      }

      from = headers['from'] || '';
      replyTo = headers['reply-to'] || '';
      subject = headers['subject'] || '';
      date = headers['date'] || '';

      const dispositionMatches = rawText.matchAll(/filename=["']?([^"'\r\n;]+)["']?/gi);
      for (const m of dispositionMatches) {
        if (m[1]) {
          attachments.push({ filename: m[1].trim() });
        }
      }
    }
  }

  if (!from) {
    const fromMatch = rawText.match(/From:\s*([^\r\n]+)/i);
    if (fromMatch) from = fromMatch[1].trim();
  }
  if (!replyTo) {
    const replyMatch = rawText.match(/Reply-To:\s*([^\r\n]+)/i);
    if (replyMatch) replyTo = replyMatch[1].trim();
  }
  if (!subject) {
    const subjMatch = rawText.match(/Subject:\s*([^\r\n]+)/i);
    if (subjMatch) subject = subjMatch[1].trim();
  }

  return {
    from,
    replyTo,
    subject,
    date,
    body,
    headers,
    isRawEml: isEml || Object.keys(headers).length > 2,
    attachments,
  };
}

export function extractUrlsFromText(text: string): Array<{ url: string; displayText?: string }> {
  const found: Array<{ url: string; displayText?: string }> = [];
  const seen = new Set<string>();

  const htmlRegex = /<a\s+(?:[^>]*?\s+)?href=["'](https?:\/\/[^"'>\s]+)["'][^>]*>(.*?)<\/a>/gi;
  let htmlMatch: RegExpExecArray | null;
  while ((htmlMatch = htmlRegex.exec(text)) !== null) {
    const linkUrl = htmlMatch[1];
    const displayText = htmlMatch[2].replace(/<[^>]+>/g, '').trim();
    if (!seen.has(linkUrl)) {
      seen.add(linkUrl);
      found.push({ url: linkUrl, displayText });
    }
  }

  const plainRegex = /https?:\/\/[^\s<>"'{}|\\^`]+[^\s<>"'{}|\\^`.,;:?!)]/gi;
  let plainMatch: RegExpExecArray | null;
  while ((plainMatch = plainRegex.exec(text)) !== null) {
    const linkUrl = plainMatch[0];
    if (!seen.has(linkUrl)) {
      seen.add(linkUrl);
      found.push({ url: linkUrl });
    }
  }

  return found.slice(0, 8);
}

export async function scanEmail(
  rawContent: string,
  isEml = false,
  attachedFiles?: Array<{ name: string; size?: number; type?: string }>
): Promise<ScanResultPayload> {
  const parsed = parseEmailContent(rawContent, isEml);
  const checks: SecurityCheckItem[] = [];

  const allAttachments = [...(parsed.attachments || [])];
  if (attachedFiles) {
    attachedFiles.forEach((f) => {
      allAttachments.push({ filename: f.name, sizeBytes: f.size, mimeType: f.type });
    });
  }

  // 1. Sender Analysis
  let senderDomain = '';
  if (parsed.from) {
    const emailMatch =
      parsed.from.match(/<([^>]+)>/) ||
      parsed.from.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    const actualAddress = emailMatch ? emailMatch[1].toLowerCase() : parsed.from.toLowerCase();
    const displayName = parsed.from.split('<')[0].replace(/['"]/g, '').trim();

    const displayLower = displayName.toLowerCase();
    senderDomain = actualAddress.split('@')[1] || '';

    const impersonatedBrand = [
      'paypal', 'apple', 'microsoft', 'google', 'amazon', 'netflix',
      'chase', 'bank of america', 'wellsfargo', 'citibank', 'irs', 'fedex', 'usps', 'dhl',
    ].find((b) => displayLower.includes(b) && !senderDomain.includes(b.replace(/\s+/g, '')));

    if (impersonatedBrand) {
      checks.push({
        id: 'sender_display_spoofing',
        title: `Sender Name Impersonation (${impersonatedBrand.toUpperCase()})`,
        status: 'failed',
        evidenceType: 'heuristic',
        summary: `The display name claims to represent "${displayName}", while the actual sender address is "${actualAddress}".`,
      });
    } else {
      checks.push({
        id: 'sender_format',
        title: 'Sender Address Inspected',
        status: 'passed',
        evidenceType: 'verification',
        summary: `Sender address observed: ${actualAddress}.`,
      });
    }

    if (parsed.replyTo) {
      const replyMatch =
        parsed.replyTo.match(/<([^>]+)>/) ||
        parsed.replyTo.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
      const replyAddress = replyMatch ? replyMatch[1].toLowerCase() : parsed.replyTo.toLowerCase();
      if (replyAddress && replyAddress !== actualAddress) {
        checks.push({
          id: 'reply_to_mismatch',
          title: 'Reply-To Address Mismatch',
          status: 'warning',
          evidenceType: 'heuristic',
          summary: `Replies would be routed to "${replyAddress}" instead of the sender address ("${actualAddress}").`,
        });
      }
    }
  } else {
    checks.push({
      id: 'missing_sender',
      title: 'Sender Header Not Provided',
      status: 'info',
      evidenceType: 'verification',
      summary: 'No sender address was included in the submitted text.',
    });
  }

  // 2. Authentication Headers (SPF, DKIM, DMARC) - Strictly only when genuinely present in headers
  const hasAuthHeaders =
    Boolean(parsed.headers['authentication-results']) || Boolean(parsed.headers['received-spf']);

  if (parsed.isRawEml && hasAuthHeaders) {
    const authResults = (parsed.headers['authentication-results'] || '').toLowerCase();
    const receivedSpf = (parsed.headers['received-spf'] || '').toLowerCase();

    const spfPass = authResults.includes('spf=pass') || receivedSpf.startsWith('pass');
    const spfFail = authResults.includes('spf=fail') || authResults.includes('spf=softfail') || receivedSpf.startsWith('fail');
    const dkimPass = authResults.includes('dkim=pass');
    const dkimFail = authResults.includes('dkim=fail');
    const dmarcPass = authResults.includes('dmarc=pass');
    const dmarcFail = authResults.includes('dmarc=fail');

    if (spfFail || dkimFail || dmarcFail) {
      checks.push({
        id: 'email_auth_failure',
        title: 'Email Authentication Header Failure',
        status: 'failed',
        evidenceType: 'verification',
        summary: 'Message authentication headers (SPF/DKIM/DMARC) reported a failure, indicating the sender may be spoofed.',
      });
    } else if ((spfPass && dkimPass) || dmarcPass) {
      checks.push({
        id: 'email_auth_passed',
        title: 'Email Authentication Headers Observed',
        status: 'passed',
        evidenceType: 'verification',
        summary: 'Original RFC headers recorded passing SPF/DKIM/DMARC verification checks.',
      });
    } else if (spfPass || dkimPass) {
      checks.push({
        id: 'email_auth_partial',
        title: 'Partial Email Authentication Observed',
        status: 'info',
        evidenceType: 'verification',
        summary: 'Partial authentication pass indicators were present in the submitted headers.',
      });
    } else {
      checks.push({
        id: 'email_auth_neutral',
        title: 'Authentication Headers Inconclusive',
        status: 'info',
        evidenceType: 'verification',
        summary: 'Message headers did not include conclusive SPF, DKIM, or DMARC results.',
      });
    }
  } else {
    checks.push({
      id: 'email_auth_unavailable',
      title: 'Email Authentication Headers Unavailable',
      status: 'info',
      evidenceType: 'verification',
      summary: 'Without original RFC email headers (from an .eml file), SPF, DKIM, and DMARC authenticity cannot be verified.',
    });
  }

  // 3. Deterministic Social Engineering & Urgency Analysis
  const bodyLower = `${parsed.subject || ''} ${parsed.body}`.toLowerCase();
  const matchedUrgency: string[] = [];
  for (const trigger of URGENCY_TRIGGERS) {
    if (bodyLower.includes(trigger)) {
      matchedUrgency.push(trigger);
    }
  }

  if (matchedUrgency.length >= 2) {
    checks.push({
      id: 'urgency_manipulation',
      title: 'Urgent Pressure & Manipulation Language',
      status: 'warning',
      evidenceType: 'heuristic',
      summary: `The message uses urgent pressure phrases commonly seen in phishing scams ("${matchedUrgency.slice(0, 3).join('", "')}").`,
    });
  } else if (matchedUrgency.length === 1) {
    checks.push({
      id: 'urgency_indicator',
      title: 'Urgency Cue Detected',
      status: 'warning',
      evidenceType: 'heuristic',
      summary: `Detected urgency phrase ("${matchedUrgency[0]}"). Attackers use artificial deadlines to rush victims.`,
    });
  }

  // 4. Supplementary Gemini Language Analysis (never overrides or invents evidence)
  const aiLang = await analyzeEmailLanguage(parsed.subject || '', parsed.body);
  if (aiLang?.suspicious && matchedUrgency.length === 0) {
    checks.push({
      id: 'ai_language_caution',
      title: 'Suspicious Wording Cues Observed',
      status: 'warning',
      evidenceType: 'heuristic',
      summary: aiLang.summary,
    });
  }

  // 5. Attachment Metadata Safety Analysis
  if (allAttachments.length > 0) {
    for (const att of allAttachments) {
      const lowerName = att.filename.toLowerCase();
      const parts = lowerName.split('.');
      const isDoubleExtension =
        parts.length > 2 && DANGEROUS_EXTENSIONS.includes(`.${parts[parts.length - 1]}`);
      const isDangerousExt = DANGEROUS_EXTENSIONS.some((ext) => lowerName.endsWith(ext));

      if (isDoubleExtension || isDangerousExt) {
        checks.push({
          id: 'dangerous_attachment',
          title: `Dangerous Executable Attachment (${att.filename})`,
          status: 'failed',
          evidenceType: 'heuristic',
          summary: `The message references a hazardous executable or script file (${att.filename}). Opening it can infect your device.`,
        });
      } else {
        checks.push({
          id: 'attachment_info',
          title: `Attachment Filename Checked (${att.filename})`,
          status: 'info',
          evidenceType: 'verification',
          summary: 'Filename extension looks standard. Note: attachment file contents are not virus-scanned.',
        });
      }
    }
  }

  // 6. Embedded Link Extraction & Real URL Scanning
  const extractedLinks = extractUrlsFromText(rawContent);
  const linkScanResults: ScanResultPayload[] = [];
  let syntheticProviders: ProviderFinding[] = [];

  for (const item of extractedLinks) {
    if (item.displayText && /^https?:\/\//i.test(item.displayText)) {
      try {
        const displayHost = new URL(item.displayText).hostname.toLowerCase();
        const actualHost = new URL(item.url).hostname.toLowerCase();
        if (displayHost !== actualHost) {
          checks.push({
            id: 'link_text_mismatch',
            title: 'Deceptive Link Destination Mismatch',
            status: 'failed',
            evidenceType: 'heuristic',
            summary: `Visible text claims the link goes to "${displayHost}", but it actually points to "${actualHost}".`,
          });
        }
      } catch {
        // Ignore unparseable display text
      }
    }

    try {
      const linkScan = await scanUrl(item.url);
      linkScanResults.push(linkScan);

      if (linkScan.verdict === 'MALICIOUS') {
        checks.push({
          id: `malicious_link_${linkScan.id.slice(0, 8)}`,
          title: 'Malicious Link Inside Email',
          status: 'failed',
          evidenceType: 'threat_intel',
          summary: `Contains a link to "${linkScan.sanitizedInput}" flagged as malicious.`,
        });
        syntheticProviders.push({
          provider: 'embedded_url_check',
          name: 'Embedded Link Check',
          status: 'malicious',
          threatType: 'Malicious link in email',
        });
      } else if (linkScan.verdict === 'SUSPICIOUS') {
        checks.push({
          id: `suspicious_link_${linkScan.id.slice(0, 8)}`,
          title: 'Suspicious Link Inside Email',
          status: 'warning',
          evidenceType: 'heuristic',
          summary: `Contains a link to "${linkScan.sanitizedInput}" with suspicious warning indicators.`,
        });
        syntheticProviders.push({
          provider: 'embedded_url_check',
          name: 'Embedded Link Check',
          status: 'suspicious',
        });
      } else if (linkScan.verdict === 'LIKELY SAFE') {
        syntheticProviders.push({
          provider: 'embedded_url_check',
          name: 'Embedded Link Check',
          status: 'clean',
        });
      } else {
        syntheticProviders.push({
          provider: 'embedded_url_check',
          name: 'Embedded Link Check',
          status: 'unavailable',
        });
      }
    } catch {
      syntheticProviders.push({
        provider: 'embedded_url_check',
        name: 'Embedded Link Check',
        status: 'unavailable',
      });
    }
  }

  // Evaluate Risk (if links were found, require link verification; otherwise structural email checks apply)
  const evaluation = evaluateRisk({
    providers: syntheticProviders,
    checks,
    targetType: 'email',
    targetIdentifier: parsed.subject || senderDomain || 'Email submission',
    requireExternalVerification: extractedLinks.length > 0,
  });

  const sanitizedLabel = parsed.subject
    ? `Subject: ${parsed.subject.slice(0, 120)}`
    : senderDomain
    ? `Sender domain: ${senderDomain}`
    : 'Email safety check';

  const finalExplanation = await generateConsumerExplanation(
    'Email',
    sanitizedLabel,
    evaluation.verdict,
    evaluation.riskLevel,
    checks,
    evaluation.explanation
  );

  return {
    id: crypto.randomUUID(),
    scanType: 'email',
    sanitizedInput: sanitizedLabel,
    timestamp: new Date().toISOString(),
    verdict: evaluation.verdict,
    riskLevel: evaluation.riskLevel,
    riskScore: evaluation.riskScore,
    riskCategory: evaluation.riskCategory,
    scoreBreakdown: evaluation.scoreBreakdown,
    verdictDescription: evaluation.verdictDescription,
    explanation: finalExplanation,
    checks,
    verificationSummary: evaluation.verificationSummary,
    metadata: {
      senderDomain: senderDomain || undefined,
      linksFound: extractedLinks.length,
      attachmentsCount: allAttachments.length,
      isRawEml: parsed.isRawEml,
    },
  };
}
