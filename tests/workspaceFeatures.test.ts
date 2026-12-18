import { describe, it, expect, beforeAll } from 'vitest';
import express from 'express';
import cookieParser from 'cookie-parser';
import { initDatabase } from '../server/db/client.ts';
import { authenticateSession } from '../server/security/auth.ts';
import { authRouter } from '../server/routes/authRoutes.ts';
import { scanRouter } from '../server/routes/scanRoutes.ts';
import { workspaceRouter } from '../server/routes/workspaceRoutes.ts';
import { AWARENESS_TOPICS } from '../server/engine/awarenessCatalog.ts';

function buildWorkspaceTestApp() {
  const app = express();
  app.use(express.json({ limit: '2mb' }));
  app.use(cookieParser());
  app.use(authenticateSession);
  app.use('/api/auth', authRouter);
  app.use('/api/scan', scanRouter);
  app.use('/api/workspace', workspaceRouter);
  return app;
}

class CookieClient {
  private baseUrl: string;
  private cookieHeader = '';

  constructor(baseUrl: string) {
    this.baseUrl = baseUrl;
  }

  async request(method: string, path: string, body?: unknown) {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (this.cookieHeader) {
      headers['Cookie'] = this.cookieHeader;
    }
    const resp = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const setCookies = resp.headers.getSetCookie?.() || [];
    for (const raw of setCookies) {
      const pair = raw.split(';')[0];
      const [name, val] = pair.split('=');
      if (val === '') {
        this.cookieHeader = '';
      } else if (name) {
        this.cookieHeader = pair;
      }
    }
    const data = await resp.json().catch(() => ({}));
    return { status: resp.status, data };
  }
}

describe('Incident Response & Cyber Awareness (Preserved Workspace Features)', () => {
  beforeAll(async () => {
    const ok = await initDatabase();
    expect(ok).toBe(true);
  });

  it('enforces auth, persistence, IDOR isolation, evidence upload rules, and quiz grading end-to-end', async () => {
    const app = buildWorkspaceTestApp();
    const server = app.listen(0);
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const owner = new CookieClient(baseUrl);
      const otherUser = new CookieClient(baseUrl);
      const guest = new CookieClient(baseUrl);

      // 1. Cyber Awareness works freely for guests & lists all 12 topics
      const guestAwareness = await guest.request('GET', '/api/workspace/awareness');
      expect(guestAwareness.status).toBe(200);
      expect(guestAwareness.data.topics.length).toBe(12);
      expect(AWARENESS_TOPICS.length).toBe(12);
      expect(guestAwareness.data.dailyTip.title).toBeTruthy();

      const firstTopic = guestAwareness.data.topics[0];
      const guestQuiz = await guest.request('POST', '/api/workspace/awareness/quiz-submit', {
        topicId: firstTopic.id,
        answers: {
          [firstTopic.quiz[0].id]: firstTopic.quiz[0].correctIndex,
          [firstTopic.quiz[1].id]: firstTopic.quiz[1].correctIndex,
        },
      });
      expect(guestQuiz.status).toBe(200);
      expect(guestQuiz.data.grading.score).toBe(2);
      expect(guestQuiz.data.grading.passed).toBe(true);
      expect(guestQuiz.data.persisted).toBe(false);

      // 2. Guest cannot access private incidents; obsolete /hardening endpoint is removed
      const guestIncidents = await guest.request('GET', '/api/workspace/incidents');
      expect(guestIncidents.status).toBe(401);

      const legacyHardening = await guest.request('GET', '/api/workspace/hardening');
      expect(legacyHardening.status).toBe(404);

      // 3. Register two distinct users
      const reg1 = await owner.request('POST', '/api/auth/register', {
        email: 'incident.owner@example.com',
        password: 'StrongPassword1!',
        fullName: 'Owner One',
      });
      expect(reg1.status).toBe(201);

      const reg2 = await otherUser.request('POST', '/api/auth/register', {
        email: 'other.user@example.com',
        password: 'StrongPassword2!',
        fullName: 'Other User',
      });
      expect(reg2.status).toBe(201);

      // 4. Incident creation with valid evidence & rejection of dangerous uploads
      const badUpload = await owner.request('POST', '/api/workspace/incidents', {
        title: 'Suspicious invoice',
        category: 'phishing_email',
        severity: 'high',
        affectedAsset: 'inbox@company.example',
        description: 'Received suspicious binary attachment claiming to be invoice.',
        evidenceFiles: [
          { filename: 'malware.exe', mimeType: 'application/octet-stream', content: 'MZfakebinary' },
        ],
      });
      expect(badUpload.status).toBe(400);

      const createInc = await owner.request('POST', '/api/workspace/incidents', {
        title: 'Fake billing link reported by team',
        category: 'phishing_email',
        severity: 'high',
        occurredAt: new Date().toISOString(),
        affectedAsset: 'billing@company.example',
        description: 'Employee received urgent billing reset email from billing-update.example.',
        evidenceNotes: 'From header mismatched Return-Path.',
        evidenceFiles: [
          {
            filename: 'headers.eml',
            mimeType: 'message/rfc822',
            content: 'From: support@billing-update.example\nSubject: Urgent Billing Update',
          },
        ],
      });
      expect(createInc.status).toBe(201);
      const incidentId = createInc.data.incident.id;
      expect(createInc.data.incident.evidenceFiles.length).toBe(1);
      expect(createInc.data.incident.timeline.length).toBe(2);

      // 5. Strict IDOR protection: otherUser cannot read, patch, or delete owner's incident
      const otherRead = await otherUser.request('GET', `/api/workspace/incidents/${incidentId}`);
      expect(otherRead.status).toBe(404);

      const otherPatch = await otherUser.request('PATCH', `/api/workspace/incidents/${incidentId}`, {
        status: 'resolved',
      });
      expect(otherPatch.status).toBe(404);

      const otherDelete = await otherUser.request('DELETE', `/api/workspace/incidents/${incidentId}`);
      expect(otherDelete.status).toBe(404);

      // 6. Owner updates workflow steps, severity, status & timeline
      const patchOwner = await owner.request('PATCH', `/api/workspace/incidents/${incidentId}`, {
        status: 'contained',
        severity: 'medium',
        completedSteps: [1, 2, 3, 4],
        timelineNote: 'Reset user session and blocked sender domain.',
      });
      expect(patchOwner.status).toBe(200);
      expect(patchOwner.data.incident.status).toBe('contained');
      expect(patchOwner.data.incident.completedSteps).toEqual([1, 2, 3, 4]);
      expect(patchOwner.data.incident.timeline.length).toBeGreaterThanOrEqual(5);

      // 7. Authenticated Cyber Awareness progress persistence
      const authQuiz = await owner.request('POST', '/api/workspace/awareness/quiz-submit', {
        topicId: 'passwords_mfa',
        answers: { pwd_q1: 1, pwd_q2: 1 },
      });
      expect(authQuiz.status).toBe(200);
      expect(authQuiz.data.persisted).toBe(true);
      expect(authQuiz.data.progress.completedTopicIds).toContain('passwords_mfa');

      const authScenario = await owner.request('POST', '/api/workspace/awareness/scenario-submit', {
        scenarioId: 'scn_ceo_giftcard',
        choiceId: 'b',
      });
      expect(authScenario.status).toBe(200);
      expect(authScenario.data.isSafe).toBe(true);
      expect(authScenario.data.progress.completedScenarioIds).toContain('scn_ceo_giftcard');
    } finally {
      server.close();
    }
  });
});
