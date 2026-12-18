import express from 'express';
import crypto from 'node:crypto';
import { scanUrl } from '../engine/urlScanner.ts';
import { scanEmail } from '../engine/emailScanner.ts';
import { inspectDomain } from '../engine/domainInspector.ts';
import {
  clearUserScanHistory,
  deleteUserScan,
  getScanById,
  getUserScanHistory,
  persistScan,
} from '../db/client.ts';
import { requireAuth, verifySameOrigin } from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import type { ScanResultPayload, ScanType, VerdictType } from '../types/index.ts';

export const scanRouter = express.Router();

const scanRateLimit = createRateLimiter({
  windowMs: 60 * 1000,
  maxRequests: 30,
  message: 'You have reached the temporary scan limit. Please wait a minute and try again.',
});

const VALID_SCAN_TYPES = new Set<string>(['url', 'qr', 'email', 'domain']);
const VALID_VERDICTS = new Set<string>(['MALICIOUS', 'SUSPICIOUS', 'LIKELY SAFE', 'UNABLE TO VERIFY']);

// 1. Scan URL
scanRouter.post('/url', scanRateLimit, async (req, res) => {
  try {
    const { url } = req.body ?? {};
    if (!url || typeof url !== 'string' || url.trim().length === 0) {
      res.status(400).json({ error: 'Please enter a website link to check.' });
      return;
    }
    if (url.length > 4096) {
      res.status(400).json({ error: 'That link is too long to check. Please verify the address and try again.' });
      return;
    }

    const result = await scanUrl(url);
    const userId = req.user?.id || null;
    result.savedToDatabase = await persistScan(result, userId);

    res.json(result);
  } catch (err: unknown) {
    console.error('[Scan Route Error - URL]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({
      error: "We couldn't complete the security check right now. Please try again later.",
    });
  }
});

// 2. Scan Decoded QR Payload
scanRouter.post('/qr-target', scanRateLimit, async (req, res) => {
  try {
    const { decodedText, payloadType } = req.body ?? {};
    if (!decodedText || typeof decodedText !== 'string' || decodedText.trim().length === 0) {
      res.status(400).json({ error: 'No QR code content was provided to check.' });
      return;
    }
    if (decodedText.length > 4096) {
      res.status(400).json({ error: 'The decoded QR code data exceeds the maximum supported length.' });
      return;
    }

    const trimmed = decodedText.trim();
    let result: ScanResultPayload;

    if (payloadType === 'url' || /^https?:\/\//i.test(trimmed) || (trimmed.includes('.') && !trimmed.includes(' '))) {
      result = await scanUrl(trimmed);
      result.scanType = 'qr';
    } else {
      const isWifi = trimmed.startsWith('WIFI:');
      const isVcard = trimmed.includes('BEGIN:VCARD');
      const label = isWifi ? 'Wi-Fi Configuration QR' : isVcard ? 'Contact Card QR' : 'Plain Text QR';

      result = {
        id: crypto.randomUUID(),
        scanType: 'qr',
        sanitizedInput: label,
        timestamp: new Date().toISOString(),
        verdict: 'LIKELY SAFE',
        riskLevel: 'low',
        riskScore: 0,
        riskCategory: 'Low Risk',
        scoreBreakdown: {
          passedCount: 1,
          warningCount: 0,
          failedCount: 0,
          notCheckedCount: 0,
          formulaNote:
            'Non-web QR payload inspected structurally. Website HTTP header and threat URL checks only apply when a QR code contains a web link.',
          evidence: [],
        },
        verdictDescription: 'This QR code contains non-web text rather than a website link.',
        explanation: {
          overallAssessment: isWifi
            ? 'This QR code stores Wi-Fi network connection details rather than a web link.'
            : isVcard
            ? 'This QR code stores contact card information rather than a web link.'
            : 'This QR code contains plain non-clickable text rather than a website link.',
          mainFindings: [
            `Verification Check: Decoded payload type is ${label} with no clickable web destination.`,
          ],
          whyProduced:
            'Because this QR code does not direct your browser to a website, it does not lead to a web phishing page.',
          recommendedAction: isWifi
            ? 'Only join the Wi-Fi network if you trust the physical location or person sharing the QR code.'
            : 'Review the decoded text carefully before acting on any phone numbers or instructions.',
          verificationLimitations:
            'Non-URL QR payloads are inspected structurally; always verify the physical source of any QR code before trusting it.',
        },
        checks: [
          {
            id: 'qr_payload_inspection',
            title: 'QR Code Content Inspected',
            status: 'passed',
            evidenceType: 'verification',
            summary: isWifi
              ? 'Standard Wi-Fi setup payload with no embedded website URL.'
              : isVcard
              ? 'Contact card payload with no embedded website URL.'
              : 'Plain text payload with no embedded website URL.',
          },
        ],
        verificationSummary: {
          completedChecks: 1,
          unavailableChecks: 0,
          confirmedThreats: 0,
        },
        metadata: {
          payloadType: isWifi ? 'wifi' : isVcard ? 'vcard' : 'text',
        },
      };
    }

    const userId = req.user?.id || null;
    result.savedToDatabase = await persistScan(result, userId);
    res.json(result);
  } catch (err: unknown) {
    console.error('[Scan Route Error - QR]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({
      error: "We couldn't complete the security check right now. Please try again later.",
    });
  }
});

// 3. Scan Email (pasted text or .eml)
scanRouter.post('/email', scanRateLimit, async (req, res) => {
  try {
    const { content, isEml, attachments } = req.body ?? {};
    if (!content || typeof content !== 'string' || content.trim().length === 0) {
      res.status(400).json({ error: 'Please paste an email message or upload an .eml file to check.' });
      return;
    }

    if (content.length > 2_000_000) {
      res.status(400).json({ error: 'Email content exceeds the 2MB maximum size limit.' });
      return;
    }

    const safeAttachments = Array.isArray(attachments)
      ? attachments
          .filter((a) => a && typeof a.name === 'string')
          .slice(0, 20)
          .map((a) => ({
            name: String(a.name).slice(0, 255),
            size: typeof a.size === 'number' ? a.size : undefined,
            type: typeof a.type === 'string' ? a.type.slice(0, 120) : undefined,
          }))
      : undefined;

    const result = await scanEmail(content, !!isEml, safeAttachments);
    const userId = req.user?.id || null;
    result.savedToDatabase = await persistScan(result, userId);

    res.json(result);
  } catch (err: unknown) {
    console.error('[Scan Route Error - Email]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({
      error: "We couldn't complete the security check right now. Please try again later.",
    });
  }
});

// 4. Inspect Website / Domain
scanRouter.post('/domain', scanRateLimit, async (req, res) => {
  try {
    const { domain } = req.body ?? {};
    if (!domain || typeof domain !== 'string' || domain.trim().length === 0) {
      res.status(400).json({ error: 'Please enter a website domain name to inspect.' });
      return;
    }
    if (domain.length > 512) {
      res.status(400).json({ error: 'The entered domain name is too long.' });
      return;
    }

    const result = await inspectDomain(domain);
    const userId = req.user?.id || null;
    result.savedToDatabase = await persistScan(result, userId);

    res.json(result);
  } catch (err: unknown) {
    console.error('[Scan Route Error - Domain]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({
      error: "We couldn't complete the security check right now. Please try again later.",
    });
  }
});

// 5. Scan History for Registered Users (with search & filter)
scanRouter.get('/history', requireAuth, async (req, res) => {
  try {
    const userId = req.user!.id;
    const rawSearch = typeof req.query.search === 'string' ? req.query.search.slice(0, 200) : '';
    const rawType = typeof req.query.scanType === 'string' ? req.query.scanType : 'all';
    const rawVerdict = typeof req.query.verdict === 'string' ? req.query.verdict : 'all';
    const limit = typeof req.query.limit === 'string' ? parseInt(req.query.limit, 10) || 50 : 50;
    const offset = typeof req.query.offset === 'string' ? parseInt(req.query.offset, 10) || 0 : 0;

    const scanType: ScanType | 'all' = VALID_SCAN_TYPES.has(rawType) ? (rawType as ScanType) : 'all';
    const verdict: VerdictType | 'all' = VALID_VERDICTS.has(rawVerdict) ? (rawVerdict as VerdictType) : 'all';

    const history = await getUserScanHistory(userId, {
      search: rawSearch,
      scanType,
      verdict,
      limit,
      offset,
    });
    res.json({ history });
  } catch (err: unknown) {
    console.error('[Scan Route Error - History]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not retrieve your saved scan history right now.' });
  }
});

// 6. Clear Own Scan History (must be registered BEFORE /:id)
scanRouter.delete('/history', verifySameOrigin, requireAuth, async (req, res) => {
  try {
    const userId = req.user!.id;
    const deletedCount = await clearUserScanHistory(userId);
    res.json({ success: true, deletedCount });
  } catch (err: unknown) {
    console.error('[Scan Route Error - Clear History]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not clear your scan history right now.' });
  }
});

// 7. Get Scan Details by ID (Ownership enforced)
scanRouter.get('/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const userId = req.user?.id || null;
    const scan = await getScanById(id, userId);

    if (!scan) {
      res.status(404).json({ error: 'Scan report not found.' });
      return;
    }

    res.json(scan);
  } catch (err: unknown) {
    console.error('[Scan Route Error - Get ID]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not retrieve this scan report right now.' });
  }
});

// 8. Delete Scan by ID (Ownership enforced)
scanRouter.delete('/:id', verifySameOrigin, requireAuth, async (req, res) => {
  try {
    const { id } = req.params;
    const userId = req.user!.id;
    const deleted = await deleteUserScan(id, userId);

    if (!deleted) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }

    res.json({ success: true });
  } catch (err: unknown) {
    console.error('[Scan Route Error - Delete]:', err instanceof Error ? err.message : 'Unknown error');
    res.status(500).json({ error: 'Could not delete this scan record right now.' });
  }
});
