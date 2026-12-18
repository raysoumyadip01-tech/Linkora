import { describe, it, expect } from 'vitest';
import { parseEmailContent, extractUrlsFromText, scanEmail } from '../server/engine/emailScanner.ts';

describe('Email Phishing Scanner - Parser, Heuristics & Link Extraction', () => {
  it('parses raw .eml RFC headers and body accurately', () => {
    const raw = `From: "Netflix Billing" <notice@netflix-account-update.example>
Reply-To: phisher@scam-server.example
Subject: Your subscription is on hold
Date: Wed, 16 Dec 2026 12:00:00 +0000
Content-Type: text/plain

Your payment failed. Update now.`;

    const parsed = parseEmailContent(raw, true);
    expect(parsed.from).toContain('notice@netflix-account-update.example');
    expect(parsed.replyTo).toContain('phisher@scam-server.example');
    expect(parsed.subject).toBe('Your subscription is on hold');
    expect(parsed.body).toContain('Your payment failed');
  });

  it('detects brand display name impersonation as MALICIOUS', async () => {
    const raw = `From: "Apple Security" <attacker@free-mailer.example>
Subject: Account locked
Date: Wed, 16 Dec 2026 12:00:00 +0000

Dear user, your Apple ID was locked.`;

    const result = await scanEmail(raw, true);
    const spoofCheck = result.checks.find((c) => c.id === 'sender_display_spoofing');
    expect(spoofCheck).toBeDefined();
    expect(spoofCheck?.status).toBe('failed');
    expect(result.verdict).toBe('MALICIOUS');
  });

  it('detects high-pressure social engineering and urgency keywords as SUSPICIOUS', async () => {
    const text = `From: billing@company-updates.example
Subject: Notice

Immediate action required! Your account has been suspended. Please confirm your password within 24 hours.`;

    const result = await scanEmail(text, false);
    const urgencyCheck = result.checks.find((c) => c.id === 'urgency_manipulation');
    expect(urgencyCheck).toBeDefined();
    expect(urgencyCheck?.status).toBe('warning');
    expect(result.verdict).toBe('SUSPICIOUS');
  });

  it('flags dangerous executable attachments and double extensions as MALICIOUS', async () => {
    const emailWithAttachment = `From: supplier@domain.example
Subject: Invoice Attached

Please see the attached invoice.`;

    const result = await scanEmail(emailWithAttachment, false, [
      { name: 'invoice_2026.pdf.exe', size: 1048576, type: 'application/octet-stream' },
    ]);

    const attCheck = result.checks.find((c) => c.id === 'dangerous_attachment');
    expect(attCheck).toBeDefined();
    expect(attCheck?.status).toBe('failed');
    expect(result.verdict).toBe('MALICIOUS');
  });

  it('handles legitimate email without claiming SPF/DKIM passed when headers are absent', async () => {
    const cleanEmail = `From: newsletter@wikipedia.org
Subject: Weekly community digest

Hello, thank you for reading our weekly summary of featured articles.`;

    const result = await scanEmail(cleanEmail, false);
    expect(result.verdict).toBe('LIKELY SAFE');
    const authMissing = result.checks.find((c) => c.id === 'email_auth_unavailable');
    expect(authMissing).toBeDefined();
  });

  it('extracts embedded links from plain text and HTML', () => {
    const body = `Hello, visit <a href="https://example.com/login">Sign in here</a> or go to https://direct-link.org/test for details.`;
    const links = extractUrlsFromText(body);
    expect(links.length).toBeGreaterThanOrEqual(2);
    expect(links.some((l) => l.url === 'https://example.com/login')).toBe(true);
    expect(links.some((l) => l.url === 'https://direct-link.org/test')).toBe(true);
  });
});
