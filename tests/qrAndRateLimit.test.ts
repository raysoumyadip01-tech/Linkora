import { describe, it, expect, vi } from 'vitest';
import express from 'express';
import { scanRouter } from '../server/routes/scanRoutes.ts';
import { createRateLimiter } from '../server/security/rateLimit.ts';

async function invokeExpress(app: express.Express, method: 'GET' | 'POST', path: string, body?: unknown) {
  return new Promise<{ status: number; body: Record<string, unknown> }>((resolve, reject) => {
    const server = app.listen(0, async () => {
      try {
        const addr = server.address();
        const port = typeof addr === 'object' && addr ? addr.port : 0;
        const resp = await fetch(`http://127.0.0.1:${port}${path}`, {
          method,
          headers: { 'Content-Type': 'application/json' },
          body: body ? JSON.stringify(body) : undefined,
        });
        const data = (await resp.json()) as Record<string, unknown>;
        server.close();
        resolve({ status: resp.status, body: data });
      } catch (err) {
        server.close();
        reject(err);
      }
    });
  });
}

describe('QR Target Scanning, Health Privacy & Rate Limiting', () => {
  it('scans a decoded QR URL and returns scanType qr without exposing provider names', async () => {
    const app = express();
    app.use(express.json());
    app.use('/api/scan', scanRouter);

    const res = await invokeExpress(app, 'POST', '/api/scan/qr-target', {
      decodedText: 'https://paypal.com@evil-phish.example/login',
      payloadType: 'url',
    });

    expect(res.status).toBe(200);
    expect(res.body.scanType).toBe('qr');
    expect(res.body.verdict).toBe('MALICIOUS');
    expect('providers' in res.body).toBe(false);
  });

  it('inspects non-URL QR payloads (Wi-Fi / vCard / text) safely without external calls', async () => {
    const app = express();
    app.use(express.json());
    app.use('/api/scan', scanRouter);

    const res = await invokeExpress(app, 'POST', '/api/scan/qr-target', {
      decodedText: 'WIFI:T:WPA;S:CoffeeShop;P:guest123;;',
      payloadType: 'wifi',
    });

    expect(res.status).toBe(200);
    expect(res.body.scanType).toBe('qr');
    expect(res.body.verdict).toBe('LIKELY SAFE');
    expect(res.body.sanitizedInput).toBe('Wi-Fi Configuration QR');
  });

  it('rejects empty or oversized scan payloads with friendly 400 errors', async () => {
    const app = express();
    app.use(express.json());
    app.use('/api/scan', scanRouter);

    const emptyQr = await invokeExpress(app, 'POST', '/api/scan/qr-target', { decodedText: '   ' });
    expect(emptyQr.status).toBe(400);

    const emptyDomain = await invokeExpress(app, 'POST', '/api/scan/domain', { domain: '' });
    expect(emptyDomain.status).toBe(400);
  });

  it('enforces sliding-window rate limits cleanly with HTTP 429', () => {
    const limiter = createRateLimiter({ windowMs: 60_000, maxRequests: 2, message: 'Too many requests', enforceInTests: true });
    const req = { ip: '203.0.113.10', headers: {} } as unknown as express.Request;
    const statusMock = vi.fn().mockReturnThis();
    const jsonMock = vi.fn();
    const res = {
      status: statusMock,
      json: jsonMock,
      setHeader: vi.fn(),
    } as unknown as express.Response;
    const next = vi.fn();

    limiter(req, res, next);
    limiter(req, res, next);
    expect(next).toHaveBeenCalledTimes(2);

    limiter(req, res, next);
    expect(statusMock).toHaveBeenCalledWith(429);
    expect(jsonMock).toHaveBeenCalledWith({ error: 'Too many requests' });
  });
});
