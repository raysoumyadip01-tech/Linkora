import express from 'express';
import cookieParser from 'cookie-parser';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { initDatabase } from './server/db/client.ts';
import { authenticateSession } from './server/security/auth.ts';
import { scanRouter } from './server/routes/scanRoutes.ts';
import { authRouter } from './server/routes/authRoutes.ts';
import { healthRouter } from './server/routes/healthRoutes.ts';
import { workspaceRouter } from './server/routes/workspaceRoutes.ts';

// Load environment variables
dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = parseInt(process.env.PORT || '3000', 10);
const isProd = process.env.NODE_ENV === 'production';

// Trust reverse proxy headers cleanly for rate limiting & IP resolution
app.set('trust proxy', 1);

// Secure HTTP Headers
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-XSS-Protection', '1; mode=block');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(self), microphone=(), geolocation=()');
  next();
});

// Parsers (2.5MB JSON limit — EML files up to 2MB, QR decoded in browser)
app.use(express.json({ limit: '2.5mb' }));
app.use(express.urlencoded({ extended: true, limit: '2.5mb' }));
app.use(cookieParser());

// Auth & Session state
app.use(authenticateSession);

// API Routes
app.use('/api/scan', scanRouter);
app.use('/api/auth', authRouter);
app.use('/api/health', healthRouter);
app.use('/api/workspace', workspaceRouter);

// Global JSON parse / unhandled API error sanitizer (never leaks stack traces)
app.use('/api', (err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error('[PhishGuard API Error]:', err instanceof Error ? err.message : 'Unknown error');
  res.status(400).json({
    error: "We couldn't complete the security check right now. Please try again later.",
  });
});

// Start server and attach frontend
async function startServer() {
  await initDatabase();

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[PhishGuard AI] Server running on http://0.0.0.0:${PORT} (${isProd ? 'production' : 'development'})`);
  });
}

startServer().catch((err) => {
  console.error('[PhishGuard AI] Fatal server boot error:', err instanceof Error ? err.message : 'Unknown error');
  process.exit(1);
});
