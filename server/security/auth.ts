import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';
import { createSession, deleteSession, getSessionUser, recordSecurityEvent } from '../db/client.ts';
import type { UserProfile } from '../types/index.ts';

declare global {
  namespace Express {
    interface Request {
      user?: UserProfile | null;
      isGuest?: boolean;
    }
  }
}

export const SESSION_COOKIE_NAME = 'linkora_session';
const LEGACY_COOKIE_NAME = 'phishguard_session';
const SESSION_DURATION_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

export async function hashPassword(password: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16).toString('hex');
    crypto.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (err, derivedKey) => {
      if (err) return reject(err);
      resolve(`${salt}:${derivedKey.toString('hex')}`);
    });
  });
}

export async function verifyPassword(password: string, combinedHash: string): Promise<boolean> {
  return new Promise((resolve, reject) => {
    const parts = combinedHash.split(':');
    if (parts.length !== 2) return resolve(false);
    const [salt, key] = parts;
    const keyBuffer = Buffer.from(key, 'hex');

    crypto.scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 }, (err, derivedKey) => {
      if (err) return reject(err);
      try {
        const match = crypto.timingSafeEqual(keyBuffer, derivedKey);
        resolve(match);
      } catch {
        resolve(false);
      }
    });
  });
}

export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function isHttpsRequest(req: Request): boolean {
  if (req.secure) return true;
  const forwardedProto = req.headers['x-forwarded-proto'];
  if (typeof forwardedProto === 'string') {
    return forwardedProto.split(',')[0].trim().toLowerCase() === 'https';
  }
  return false;
}

function setSessionCookie(res: Response, req: Request, rawToken: string): void {
  const https = isHttpsRequest(req);
  if (https) {
    res.cookie(SESSION_COOKIE_NAME, rawToken, {
      httpOnly: true,
      secure: true,
      sameSite: 'none',
      partitioned: true,
      maxAge: SESSION_DURATION_MS,
      path: '/',
    });
  } else {
    res.cookie(SESSION_COOKIE_NAME, rawToken, {
      httpOnly: true,
      secure: false,
      sameSite: 'lax',
      maxAge: SESSION_DURATION_MS,
      path: '/',
    });
  }
}

function clearSessionCookies(res: Response, req: Request): void {
  const https = isHttpsRequest(req);
  const opts = https
    ? { httpOnly: true, secure: true, sameSite: 'none' as const, partitioned: true, path: '/' }
    : { httpOnly: true, secure: false, sameSite: 'lax' as const, path: '/' };
  res.clearCookie(SESSION_COOKIE_NAME, opts);
  res.clearCookie(LEGACY_COOKIE_NAME, opts);
}

export async function establishUserSession(res: Response, userId: string, req: Request): Promise<string> {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashToken(rawToken);
  const sessionId = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + SESSION_DURATION_MS);

  await createSession(sessionId, userId, tokenHash, expiresAt);
  setSessionCookie(res, req, rawToken);

  await recordSecurityEvent(
    userId,
    'login_success',
    req.ip || null,
    req.headers['user-agent'] || null,
    { timestamp: new Date().toISOString() }
  );

  return rawToken;
}

export async function clearUserSession(
  req: Request,
  res: Response,
  options?: { skipAuditEvent?: boolean }
): Promise<void> {
  const token = req.cookies?.[SESSION_COOKIE_NAME] || req.cookies?.[LEGACY_COOKIE_NAME];
  if (token && typeof token === 'string') {
    const tokenHash = hashToken(token);
    await deleteSession(tokenHash);
  }

  clearSessionCookies(res, req);

  if (req.user && !options?.skipAuditEvent) {
    await recordSecurityEvent(
      req.user.id,
      'logout',
      req.ip || null,
      req.headers['user-agent'] || null,
      {}
    );
  }
}

export async function authenticateSession(req: Request, _res: Response, next: NextFunction): Promise<void> {
  try {
    const token = req.cookies?.[SESSION_COOKIE_NAME] || req.cookies?.[LEGACY_COOKIE_NAME];
    if (!token || typeof token !== 'string') {
      req.user = null;
      req.isGuest = true;
      return next();
    }

    const tokenHash = hashToken(token);
    const user = await getSessionUser(tokenHash);

    if (user) {
      req.user = user;
      req.isGuest = false;
    } else {
      req.user = null;
      req.isGuest = true;
    }
    next();
  } catch (err) {
    console.error('[Auth Middleware] Error validating session:', err instanceof Error ? err.message : 'Unknown error');
    req.user = null;
    req.isGuest = true;
    next();
  }
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  if (!req.user) {
    res.status(401).json({
      error: 'Please sign in to access this feature.',
      code: 'AUTH_REQUIRED',
    });
    return;
  }
  next();
}

// Verify Origin matches host on cookie-authenticated mutations to prevent CSRF
export function verifySameOrigin(req: Request, res: Response, next: NextFunction): void {
  const origin = req.headers.origin;
  if (!origin) {
    next();
    return;
  }

  const forwardedHost = req.headers['x-forwarded-host'];
  const expectedHost = (typeof forwardedHost === 'string' ? forwardedHost.split(',')[0].trim() : req.headers.host || '').toLowerCase();

  try {
    const originHost = new URL(origin).host.toLowerCase();
    if (!expectedHost || originHost === expectedHost) {
      next();
      return;
    }
  } catch {
    // Malformed origin header
  }

  res.status(403).json({
    error: 'Request origin could not be verified.',
  });
}
