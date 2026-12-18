import { describe, it, expect, beforeAll } from 'vitest';
import express from 'express';
import cookieParser from 'cookie-parser';
import { initDatabase, getDatabaseStatus } from '../server/db/client.ts';
import { authenticateSession } from '../server/security/auth.ts';
import { authRouter } from '../server/routes/authRoutes.ts';
import { scanRouter } from '../server/routes/scanRoutes.ts';

function buildTestApp() {
  const app = express();
  app.use(express.json());
  app.use(cookieParser());
  app.use(authenticateSession);
  app.use('/api/auth', authRouter);
  app.use('/api/scan', scanRouter);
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

describe('Auth, Persistent Scan History, User Isolation & Settings', () => {
  beforeAll(async () => {
    const ok = await initDatabase();
    expect(ok).toBe(true);
    const dbStatus = await getDatabaseStatus();
    expect(dbStatus.connected).toBe(true);
  });

  it('completes full sign-up, scan persistence, history search/filter, logout/login, settings, delete, and account deletion', async () => {
    const app = buildTestApp();
    const server = app.listen(0);
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const userA = new CookieClient(baseUrl);
      const userB = new CookieClient(baseUrl);
      const guest = new CookieClient(baseUrl);

      // 1. Guest access works for scanning, denied for personal history
      const guestScan = await guest.request('POST', '/api/scan/url', { url: 'https://wikipedia.org' });
      expect(guestScan.status).toBe(200);
      expect(guestScan.data.verdict).toBe('LIKELY SAFE');

      const guestHist = await guest.request('GET', '/api/scan/history');
      expect(guestHist.status).toBe(401);

      // 2. Register User A & User B
      const regA = await userA.request('POST', '/api/auth/register', {
        email: 'alice@example.com',
        password: 'StrongPassword1!',
        fullName: 'Alice Reader',
      });
      expect(regA.status).toBe(201);
      expect(regA.data.user.email).toBe('alice@example.com');

      const regB = await userB.request('POST', '/api/auth/register', {
        email: 'bob@example.com',
        password: 'StrongPassword2!',
        fullName: 'Bob Tester',
      });
      expect(regB.status).toBe(201);

      // 3. Session persistence check (/me)
      const meA = await userA.request('GET', '/api/auth/me');
      expect(meA.status).toBe(200);
      expect(meA.data.user.email).toBe('alice@example.com');

      // 4. User A runs scans across multiple types
      const scanUrlRes = await userA.request('POST', '/api/scan/url', {
        url: 'https://paypal.com@evil-phish.example/login',
      });
      expect(scanUrlRes.status).toBe(200);
      expect(scanUrlRes.data.verdict).toBe('MALICIOUS');
      expect(scanUrlRes.data.savedToDatabase).toBe(true);

      const scanEmailRes = await userA.request('POST', '/api/scan/email', {
        content: 'Subject: Meeting notes\n\nHi team, here is the agenda for Friday.',
        isEml: false,
      });
      expect(scanEmailRes.status).toBe(200);
      expect(scanEmailRes.data.savedToDatabase).toBe(true);

      // User B runs one scan
      const scanBRes = await userB.request('POST', '/api/scan/domain', { domain: 'wikipedia.org' });
      expect(scanBRes.status).toBe(200);
      expect(scanBRes.data.savedToDatabase).toBe(true);

      // 5. User A retrieves own history & filters; User B cannot see or delete User A's scans
      const histA = await userA.request('GET', '/api/scan/history');
      expect(histA.status).toBe(200);
      expect(histA.data.history.length).toBe(2);

      const filteredMalicious = await userA.request('GET', '/api/scan/history?verdict=MALICIOUS&search=evil-phish');
      expect(filteredMalicious.status).toBe(200);
      expect(filteredMalicious.data.history.length).toBe(1);

      const bReadA = await userB.request('GET', `/api/scan/${scanUrlRes.data.id}`);
      expect(bReadA.status).toBe(404);

      const bDelA = await userB.request('DELETE', `/api/scan/${scanUrlRes.data.id}`);
      expect(bDelA.status).toBe(404);

      // 6. Logout and Sign back in -> history & theme preferences persist
      const prefRes = await userA.request('PUT', '/api/auth/preferences', { theme: 'dark' });
      expect(prefRes.status).toBe(200);
      expect(prefRes.data.preferences.theme).toBe('dark');

      const logoutRes = await userA.request('POST', '/api/auth/logout');
      expect(logoutRes.status).toBe(200);

      const afterLogoutMe = await userA.request('GET', '/api/auth/me');
      expect(afterLogoutMe.data.user).toBeNull();

      const loginAgain = await userA.request('POST', '/api/auth/login', {
        email: 'alice@example.com',
        password: 'StrongPassword1!',
      });
      expect(loginAgain.status).toBe(200);
      expect(loginAgain.data.preferences.theme).toBe('dark');

      const histAfterRelogin = await userA.request('GET', '/api/scan/history');
      expect(histAfterRelogin.data.history.length).toBe(2);

      // 7. Delete single scan & Clear remaining history (User B's scan stays intact)
      const delOne = await userA.request('DELETE', `/api/scan/${scanUrlRes.data.id}`);
      expect(delOne.status).toBe(200);

      const afterDelOne = await userA.request('GET', '/api/scan/history');
      expect(afterDelOne.data.history.length).toBe(1);

      const clearAll = await userA.request('DELETE', '/api/scan/history');
      expect(clearAll.status).toBe(200);
      expect(clearAll.data.deletedCount).toBe(1);

      const histB = await userB.request('GET', '/api/scan/history');
      expect(histB.data.history.length).toBe(1);

      // 8. Profile update & Password change
      const profUpdate = await userA.request('PATCH', '/api/auth/profile', { fullName: 'Alice Updated' });
      expect(profUpdate.status).toBe(200);
      expect(profUpdate.data.user.fullName).toBe('Alice Updated');

      const passChange = await userA.request('POST', '/api/auth/change-password', {
        currentPassword: 'StrongPassword1!',
        newPassword: 'UpdatedPassword9!',
      });
      expect(passChange.status).toBe(200);

      // 9. Delete Account with confirmation & password
      const delAccount = await userA.request('DELETE', '/api/auth/account', {
        confirmation: 'DELETE',
        password: 'UpdatedPassword9!',
      });
      expect(delAccount.status).toBe(200);
      expect(delAccount.data.success).toBe(true);

      const loginDeleted = await userA.request('POST', '/api/auth/login', {
        email: 'alice@example.com',
        password: 'UpdatedPassword9!',
      });
      expect(loginDeleted.status).toBe(401);
    } finally {
      server.close();
    }
  });
});
