import pg from 'pg';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import type {
  AwarenessProgressState,
  DatabaseStatus,
  IncidentCategory,
  IncidentEvidenceAttachment,
  IncidentRecord,
  IncidentSeverity,
  IncidentStatus,
  IncidentTimelineEntry,
  ScanHistoryItem,
  ScanResultPayload,
  ScanType,
  UserPreferences,
  UserProfile,
  VerdictType,
} from '../types/index.ts';

const { Pool } = pg;

type DbEngine = 'neon-postgresql' | 'local-sqlite' | 'none';

let pool: pg.Pool | null = null;
let sqliteDb: DatabaseSync | null = null;
let activeEngine: DbEngine = 'none';

interface MemoryScanEntry {
  ownerUserId: string | null;
  payload: ScanResultPayload;
}

const guestMemoryScans = new Map<string, MemoryScanEntry>();

function isValidPostgresUrl(url: string | undefined): url is string {
  if (!url) return false;
  const trimmed = url.trim();
  if (!trimmed) return false;
  if (
    trimmed.includes('YOUR_') ||
    trimmed.includes('MY_') ||
    trimmed.includes('placeholder')
  ) {
    return false;
  }
  return trimmed.startsWith('postgres://') || trimmed.startsWith('postgresql://');
}

async function tryConnectPostgres(connectionString: string): Promise<pg.Pool | null> {
  // Attempt 1 & 2 with standard pg.Pool (allows Neon serverless cold wake)
  for (let attempt = 1; attempt <= 2; attempt++) {
    const candidate = new Pool({
      connectionString,
      ssl: { rejectUnauthorized: false },
      max: 10,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 15000,
    });

    try {
      const client = await candidate.connect();
      try {
        await client.query('SELECT 1');
        await bootstrapPostgresTables(client);
        return candidate;
      } finally {
        client.release();
      }
    } catch (err: unknown) {
      await candidate.end().catch(() => {});
      const code = (err as { code?: string })?.code || 'ERR';
      const msg = err instanceof Error ? err.message : 'Unknown error';
      console.warn(`[Linkora DB] PostgreSQL attempt ${attempt} failed (${code}): ${msg}`);
      if (attempt === 1) {
        await new Promise((r) => setTimeout(r, 1200));
      }
    }
  }

  return null;
}

async function initSqliteFallback(): Promise<boolean> {
  try {
    const { DatabaseSync } = await import('node:sqlite');
    const dataDir = path.resolve(process.cwd(), '.data');
    fs.mkdirSync(dataDir, { recursive: true });
    const dbPath =
      process.env.NODE_ENV === 'test' || process.env.VITEST === 'true'
        ? ':memory:'
        : path.join(dataDir, 'linkora.db');

    const db = new DatabaseSync(dbPath);
    db.exec('PRAGMA foreign_keys = ON;');
    if (dbPath !== ':memory:') {
      db.exec('PRAGMA journal_mode = WAL;');
    }
    bootstrapSqliteTables(db);
    sqliteDb = db;
    activeEngine = 'local-sqlite';
    return true;
  } catch (err: unknown) {
    console.warn(
      '[Linkora DB] Local SQLite initialization failed:',
      err instanceof Error ? err.message : 'Unknown error'
    );
    return false;
  }
}

export async function initDatabase(): Promise<boolean> {
  const databaseUrl = process.env.DATABASE_URL;

  if (isValidPostgresUrl(databaseUrl)) {
    const pgPool = await tryConnectPostgres(databaseUrl);
    if (pgPool) {
      pool = pgPool;
      activeEngine = 'neon-postgresql';
      console.info('[Linkora DB] Connected to PostgreSQL database.');
      return true;
    }
  }

  // When DATABASE_URL is not configured or unreachable in local preview, use persistent local SQLite
  if (process.env.DISABLE_LOCAL_DB_FALLBACK !== 'true') {
    const sqliteOk = await initSqliteFallback();
    if (sqliteOk) {
      console.info('[Linkora DB] Active persistent database: local SQLite (.data/linkora.db).');
      return true;
    }
  }

  activeEngine = 'none';
  return false;
}

async function bootstrapPostgresTables(client: pg.PoolClient) {
  await client.query(`
    CREATE TABLE IF NOT EXISTS users (
      id VARCHAR(36) PRIMARY KEY,
      email VARCHAR(255) UNIQUE NOT NULL,
      password_hash VARCHAR(255) NOT NULL,
      full_name VARCHAR(255),
      created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
      updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
    );

    ALTER TABLE users
      ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP;

    CREATE TABLE IF NOT EXISTS sessions (
      id VARCHAR(36) PRIMARY KEY,
      user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash VARCHAR(64) UNIQUE NOT NULL,
      expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
      created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS scans (
      id VARCHAR(36) PRIMARY KEY,
      user_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
      scan_type VARCHAR(32) NOT NULL,
      original_input_reference VARCHAR(500),
      normalized_input TEXT NOT NULL,
      verdict VARCHAR(32) NOT NULL,
      risk_level VARCHAR(32) NOT NULL,
      evidence_summary TEXT,
      provider_status JSONB DEFAULT '{}',
      created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS scan_results (
      id VARCHAR(36) PRIMARY KEY,
      scan_id VARCHAR(36) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
      full_details JSONB NOT NULL,
      created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS user_preferences (
      id VARCHAR(36) PRIMARY KEY,
      user_id VARCHAR(36) UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      theme VARCHAR(32) DEFAULT 'light',
      notifications_enabled BOOLEAN DEFAULT false,
      safe_browsing_mode VARCHAR(32) DEFAULT 'strict',
      updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS security_events (
      id VARCHAR(36) PRIMARY KEY,
      user_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
      event_type VARCHAR(64) NOT NULL,
      ip_address VARCHAR(64),
      user_agent TEXT,
      details JSONB,
      created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS incidents (
      id VARCHAR(36) PRIMARY KEY,
      user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title VARCHAR(200) NOT NULL,
      category VARCHAR(48) NOT NULL,
      severity VARCHAR(24) NOT NULL,
      status VARCHAR(24) NOT NULL,
      occurred_at VARCHAR(64) NOT NULL,
      affected_asset VARCHAR(255) NOT NULL,
      description TEXT NOT NULL,
      evidence_notes TEXT DEFAULT '',
      evidence_files JSONB DEFAULT '[]',
      completed_steps JSONB DEFAULT '[]',
      timeline JSONB DEFAULT '[]',
      created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
      updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS awareness_progress (
      user_id VARCHAR(36) PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      completed_topics JSONB NOT NULL DEFAULT '[]',
      quiz_results JSONB NOT NULL DEFAULT '{}',
      completed_scenarios JSONB NOT NULL DEFAULT '[]',
      updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);
    CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_scans_user_verdict ON scans(user_id, verdict);
    CREATE INDEX IF NOT EXISTS idx_scans_user_type ON scans(user_id, scan_type);
    CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
    CREATE INDEX IF NOT EXISTS idx_incidents_user_updated ON incidents(user_id, updated_at DESC);
  `);
}

function bootstrapSqliteTables(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      full_name TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT UNIQUE NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      scan_type TEXT NOT NULL,
      original_input_reference TEXT,
      normalized_input TEXT NOT NULL,
      verdict TEXT NOT NULL,
      risk_level TEXT NOT NULL,
      evidence_summary TEXT,
      provider_status TEXT DEFAULT '{}',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS scan_results (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
      full_details TEXT NOT NULL,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS user_preferences (
      id TEXT PRIMARY KEY,
      user_id TEXT UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      theme TEXT DEFAULT 'light',
      notifications_enabled INTEGER DEFAULT 0,
      safe_browsing_mode TEXT DEFAULT 'strict',
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS security_events (
      id TEXT PRIMARY KEY,
      user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      event_type TEXT NOT NULL,
      ip_address TEXT,
      user_agent TEXT,
      details TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS incidents (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL,
      occurred_at TEXT NOT NULL,
      affected_asset TEXT NOT NULL,
      description TEXT NOT NULL,
      evidence_notes TEXT DEFAULT '',
      evidence_files TEXT DEFAULT '[]',
      completed_steps TEXT DEFAULT '[]',
      timeline TEXT DEFAULT '[]',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS awareness_progress (
      user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      completed_topics TEXT NOT NULL DEFAULT '[]',
      quiz_results TEXT NOT NULL DEFAULT '{}',
      completed_scenarios TEXT NOT NULL DEFAULT '[]',
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    );

    CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);
    CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
    CREATE INDEX IF NOT EXISTS idx_incidents_user_updated ON incidents(user_id, updated_at DESC);
  `);
}

export async function getDatabaseStatus(): Promise<DatabaseStatus> {
  if (activeEngine === 'neon-postgresql' && pool) {
    try {
      const res = await pool.query('SELECT COUNT(*) as count FROM scans');
      return {
        connected: true,
        type: 'neon-postgresql',
        message: 'Connected.',
        totalScansRecorded: parseInt(String(res.rows[0]?.count || '0'), 10),
      };
    } catch {
      return {
        connected: false,
        type: 'neon-postgresql',
        message: 'Account storage is temporarily unavailable.',
      };
    }
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    try {
      const row = sqliteDb.prepare('SELECT COUNT(*) as count FROM scans').get() as { count?: number } | undefined;
      return {
        connected: true,
        type: 'local-sqlite',
        message: 'Connected.',
        totalScansRecorded: Number(row?.count || 0),
      };
    } catch {
      return {
        connected: false,
        type: 'local-sqlite',
        message: 'Account storage is temporarily unavailable.',
      };
    }
  }

  return {
    connected: false,
    type: 'unconfigured',
    message: 'Account saving is unavailable right now. You can run full security checks in Guest mode.',
  };
}

function buildPrivacySafeReference(payload: ScanResultPayload): string {
  if (payload.scanType === 'email') {
    return payload.sanitizedInput.slice(0, 140);
  }
  if (payload.scanType === 'url' || payload.scanType === 'qr') {
    try {
      const parsed = new URL(payload.sanitizedInput);
      return `${parsed.protocol}//${parsed.hostname}${parsed.pathname}`.slice(0, 250);
    } catch {
      return payload.sanitizedInput.slice(0, 250);
    }
  }
  return payload.sanitizedInput.slice(0, 250);
}

function extractFindingsHighlight(details: ScanResultPayload | undefined): string[] {
  if (!details?.checks) return [];
  const prioritized = [
    ...details.checks.filter((c) => c.status === 'failed'),
    ...details.checks.filter((c) => c.status === 'warning'),
  ];
  const picks = prioritized.length > 0 ? prioritized : details.checks.slice(0, 2);
  return picks.slice(0, 3).map((c) => c.title);
}

export async function persistScan(payload: ScanResultPayload, userId?: string | null): Promise<boolean> {
  // Keep transient lookup only scoped to owner (or guest if userId is null)
  guestMemoryScans.set(payload.id, {
    ownerUserId: userId || null,
    payload,
  });
  if (guestMemoryScans.size > 200) {
    const firstKey = guestMemoryScans.keys().next().value;
    if (firstKey) guestMemoryScans.delete(firstKey);
  }

  const privacyRef = buildPrivacySafeReference(payload);
  const shortExplanation = (payload.explanation?.overallAssessment || payload.verdictDescription || '').slice(0, 500);

  if (activeEngine === 'neon-postgresql' && pool) {
    const sanitizedStoredPayload: ScanResultPayload = {
      ...payload,
      sanitizedInput: privacyRef,
      savedToDatabase: true,
    };

    try {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query(
          `INSERT INTO scans (id, user_id, scan_type, original_input_reference, normalized_input, verdict, risk_level, evidence_summary, provider_status, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
          [
            payload.id,
            userId || null,
            payload.scanType,
            privacyRef,
            privacyRef,
            payload.verdict,
            payload.riskLevel,
            shortExplanation,
            JSON.stringify(payload.verificationSummary),
            new Date(payload.timestamp),
          ]
        );
        await client.query(
          `INSERT INTO scan_results (id, scan_id, full_details, created_at)
           VALUES ($1, $2, $3, $4)`,
          [
            crypto.randomUUID(),
            payload.id,
            JSON.stringify(sanitizedStoredPayload),
            new Date(payload.timestamp),
          ]
        );
        await client.query('COMMIT');
        return true;
      } catch (e) {
        await client.query('ROLLBACK');
        throw e;
      } finally {
        client.release();
      }
    } catch (err) {
      console.error('[Linkora DB] Failed to persist scan summary:', err instanceof Error ? err.message : 'Unknown error');
      return false;
    }
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const sanitizedStoredPayload: ScanResultPayload = {
      ...payload,
      sanitizedInput: privacyRef,
      savedToDatabase: true,
    };
    const isoTime = new Date(payload.timestamp).toISOString();

    try {
      sqliteDb.exec('BEGIN');
      sqliteDb
        .prepare(
          `INSERT INTO scans (id, user_id, scan_type, original_input_reference, normalized_input, verdict, risk_level, evidence_summary, provider_status, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          payload.id,
          userId || null,
          payload.scanType,
          privacyRef,
          privacyRef,
          payload.verdict,
          payload.riskLevel,
          shortExplanation,
          JSON.stringify(payload.verificationSummary),
          isoTime
        );
      sqliteDb
        .prepare(
          `INSERT INTO scan_results (id, scan_id, full_details, created_at)
           VALUES (?, ?, ?, ?)`
        )
        .run(crypto.randomUUID(), payload.id, JSON.stringify(sanitizedStoredPayload), isoTime);
      sqliteDb.exec('COMMIT');
      return true;
    } catch (err) {
      try {
        sqliteDb.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure
      }
      console.error('[Linkora DB] Failed to persist SQLite scan summary:', err instanceof Error ? err.message : 'Unknown error');
      return false;
    }
  }

  return false;
}

export interface HistoryFilterOptions {
  limit?: number;
  offset?: number;
  search?: string;
  scanType?: ScanType | 'all';
  verdict?: VerdictType | 'all';
}

export async function getUserScanHistory(
  userId: string,
  options: HistoryFilterOptions = {}
): Promise<ScanHistoryItem[]> {
  const limit = Math.min(Math.max(options.limit ?? 50, 1), 100);
  const offset = Math.max(options.offset ?? 0, 0);
  const search = options.search?.trim() || '';
  const scanType = options.scanType && options.scanType !== 'all' ? options.scanType : null;
  const verdict = options.verdict && options.verdict !== 'all' ? options.verdict : null;

  if (activeEngine === 'neon-postgresql' && pool) {
    const conditions: string[] = ['s.user_id = $1'];
    const params: unknown[] = [userId];

    if (scanType) {
      params.push(scanType);
      conditions.push(`s.scan_type = $${params.length}`);
    }
    if (verdict) {
      params.push(verdict);
      conditions.push(`s.verdict = $${params.length}`);
    }
    if (search) {
      params.push(`%${search}%`);
      conditions.push(`(s.original_input_reference ILIKE $${params.length} OR s.evidence_summary ILIKE $${params.length})`);
    }

    params.push(limit, offset);
    const limitIdx = params.length - 1;
    const offsetIdx = params.length;

    const result = await pool.query(
      `SELECT s.id, s.scan_type, s.original_input_reference, s.verdict, s.risk_level, s.evidence_summary, s.created_at,
              sr.full_details
       FROM scans s
       LEFT JOIN scan_results sr ON s.id = sr.scan_id
       WHERE ${conditions.join(' AND ')}
       ORDER BY s.created_at DESC
       LIMIT $${limitIdx} OFFSET $${offsetIdx}`,
      params
    );

    return result.rows.map((row) => {
      const details = row.full_details as ScanResultPayload | undefined;
      return {
        id: row.id,
        scanType: row.scan_type,
        sanitizedInput: row.original_input_reference,
        verdict: row.verdict,
        riskLevel: row.risk_level,
        riskScore: details?.riskScore ?? null,
        riskCategory: details?.riskCategory,
        evidenceSummary: row.evidence_summary || '',
        findingsHighlight: extractFindingsHighlight(details),
        createdAt: new Date(row.created_at).toISOString(),
        details,
      };
    });
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const conditions: string[] = ['s.user_id = ?'];
    const params: Array<string | number> = [userId];

    if (scanType) {
      conditions.push('s.scan_type = ?');
      params.push(scanType);
    }
    if (verdict) {
      conditions.push('s.verdict = ?');
      params.push(verdict);
    }
    if (search) {
      const like = `%${search.toLowerCase()}%`;
      conditions.push('(LOWER(s.original_input_reference) LIKE ? OR LOWER(COALESCE(s.evidence_summary, \'\')) LIKE ?)');
      params.push(like, like);
    }

    params.push(limit, offset);

    const rows = sqliteDb
      .prepare(
        `SELECT s.id, s.scan_type, s.original_input_reference, s.verdict, s.risk_level, s.evidence_summary, s.created_at,
                sr.full_details
         FROM scans s
         LEFT JOIN scan_results sr ON s.id = sr.scan_id
         WHERE ${conditions.join(' AND ')}
         ORDER BY s.created_at DESC
         LIMIT ? OFFSET ?`
      )
      .all(...params) as Array<{
      id: string;
      scan_type: ScanType;
      original_input_reference: string;
      verdict: VerdictType;
      risk_level: ScanHistoryItem['riskLevel'];
      evidence_summary: string;
      created_at: string;
      full_details: string | null;
    }>;

    return rows.map((row) => {
      let details: ScanResultPayload | undefined;
      if (row.full_details) {
        try {
          details = JSON.parse(row.full_details) as ScanResultPayload;
        } catch {
          details = undefined;
        }
      }
      return {
        id: row.id,
        scanType: row.scan_type,
        sanitizedInput: row.original_input_reference,
        verdict: row.verdict,
        riskLevel: row.risk_level,
        riskScore: details?.riskScore ?? null,
        riskCategory: details?.riskCategory,
        evidenceSummary: row.evidence_summary || '',
        findingsHighlight: extractFindingsHighlight(details),
        createdAt: row.created_at,
        details,
      };
    });
  }

  return [];
}

export async function getScanById(scanId: string, userId?: string | null): Promise<ScanResultPayload | null> {
  const memoryEntry = guestMemoryScans.get(scanId);
  if (memoryEntry) {
    // Only allow access if scan was unowned guest scan OR owned by the requesting user
    if (memoryEntry.ownerUserId === null || (userId && memoryEntry.ownerUserId === userId)) {
      return memoryEntry.payload;
    }
    return null;
  }

  if (activeEngine === 'neon-postgresql' && pool) {
    if (userId) {
      const result = await pool.query(
        'SELECT full_details FROM scan_results sr JOIN scans s ON sr.scan_id = s.id WHERE s.id = $1 AND s.user_id = $2',
        [scanId, userId]
      );
      if (result.rows.length === 0) return null;
      return result.rows[0].full_details as ScanResultPayload;
    }
    const result = await pool.query(
      'SELECT full_details FROM scan_results sr JOIN scans s ON sr.scan_id = s.id WHERE s.id = $1 AND s.user_id IS NULL',
      [scanId]
    );
    if (result.rows.length === 0) return null;
    return result.rows[0].full_details as ScanResultPayload;
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const row = userId
      ? (sqliteDb
          .prepare('SELECT full_details FROM scan_results sr JOIN scans s ON sr.scan_id = s.id WHERE s.id = ? AND s.user_id = ?')
          .get(scanId, userId) as { full_details?: string } | undefined)
      : (sqliteDb
          .prepare('SELECT full_details FROM scan_results sr JOIN scans s ON sr.scan_id = s.id WHERE s.id = ? AND s.user_id IS NULL')
          .get(scanId) as { full_details?: string } | undefined);

    if (!row?.full_details) return null;
    return JSON.parse(row.full_details) as ScanResultPayload;
  }

  return null;
}

export async function deleteUserScan(scanId: string, userId: string): Promise<boolean> {
  const mem = guestMemoryScans.get(scanId);
  if (mem && mem.ownerUserId === userId) {
    guestMemoryScans.delete(scanId);
  }

  if (activeEngine === 'neon-postgresql' && pool) {
    const result = await pool.query(
      'DELETE FROM scans WHERE id = $1 AND user_id = $2 RETURNING id',
      [scanId, userId]
    );
    return (result.rowCount ?? 0) > 0;
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const info = sqliteDb
      .prepare('DELETE FROM scans WHERE id = ? AND user_id = ?')
      .run(scanId, userId);
    return Number(info.changes) > 0;
  }

  return false;
}

export async function clearUserScanHistory(userId: string): Promise<number> {
  for (const [id, entry] of guestMemoryScans.entries()) {
    if (entry.ownerUserId === userId) {
      guestMemoryScans.delete(id);
    }
  }

  if (activeEngine === 'neon-postgresql' && pool) {
    const result = await pool.query('DELETE FROM scans WHERE user_id = $1', [userId]);
    return result.rowCount ?? 0;
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const info = sqliteDb.prepare('DELETE FROM scans WHERE user_id = ?').run(userId);
    return Number(info.changes);
  }

  throw new Error('Database is unavailable.');
}

export async function createUser(
  id: string,
  email: string,
  passwordHash: string,
  fullName: string | null
): Promise<UserProfile> {
  const cleanEmail = email.toLowerCase().trim();

  if (activeEngine === 'neon-postgresql' && pool) {
    const res = await pool.query(
      `INSERT INTO users (id, email, password_hash, full_name)
       VALUES ($1, $2, $3, $4)
       RETURNING id, email, full_name, created_at`,
      [id, cleanEmail, passwordHash, fullName]
    );
    const row = res.rows[0];
    return {
      id: row.id,
      email: row.email,
      fullName: row.full_name,
      createdAt: new Date(row.created_at).toISOString(),
    };
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const now = new Date().toISOString();
    sqliteDb
      .prepare('INSERT INTO users (id, email, password_hash, full_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)')
      .run(id, cleanEmail, passwordHash, fullName, now, now);
    return {
      id,
      email: cleanEmail,
      fullName,
      createdAt: now,
    };
  }

  throw new Error('Database is unavailable.');
}

export async function findUserByEmail(email: string) {
  const cleanEmail = email.toLowerCase().trim();

  if (activeEngine === 'neon-postgresql' && pool) {
    const res = await pool.query(
      'SELECT id, email, password_hash, full_name, created_at FROM users WHERE email = $1',
      [cleanEmail]
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      ...row,
      created_at: new Date(row.created_at).toISOString(),
    };
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const row = sqliteDb
      .prepare('SELECT id, email, password_hash, full_name, created_at FROM users WHERE email = ?')
      .get(cleanEmail) as
      | { id: string; email: string; password_hash: string; full_name: string | null; created_at: string }
      | undefined;
    return row || null;
  }

  return null;
}

export async function findUserWithPasswordById(userId: string) {
  if (activeEngine === 'neon-postgresql' && pool) {
    const res = await pool.query(
      'SELECT id, email, password_hash, full_name, created_at FROM users WHERE id = $1',
      [userId]
    );
    return res.rows[0] || null;
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const row = sqliteDb
      .prepare('SELECT id, email, password_hash, full_name, created_at FROM users WHERE id = ?')
      .get(userId) as
      | { id: string; email: string; password_hash: string; full_name: string | null; created_at: string }
      | undefined;
    return row || null;
  }

  return null;
}

export async function findUserById(id: string): Promise<UserProfile | null> {
  if (activeEngine === 'neon-postgresql' && pool) {
    const res = await pool.query('SELECT id, email, full_name, created_at FROM users WHERE id = $1', [id]);
    const row = res.rows[0];
    if (!row) return null;
    return {
      id: row.id,
      email: row.email,
      fullName: row.full_name,
      createdAt: new Date(row.created_at).toISOString(),
    };
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const row = sqliteDb
      .prepare('SELECT id, email, full_name, created_at FROM users WHERE id = ?')
      .get(id) as { id: string; email: string; full_name: string | null; created_at: string } | undefined;
    if (!row) return null;
    return {
      id: row.id,
      email: row.email,
      fullName: row.full_name,
      createdAt: row.created_at,
    };
  }

  return null;
}

export async function updateUserProfile(userId: string, fullName: string | null): Promise<UserProfile | null> {
  if (activeEngine === 'neon-postgresql' && pool) {
    const res = await pool.query(
      `UPDATE users SET full_name = $1, updated_at = CURRENT_TIMESTAMP
       WHERE id = $2
       RETURNING id, email, full_name, created_at`,
      [fullName, userId]
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      id: row.id,
      email: row.email,
      fullName: row.full_name,
      createdAt: new Date(row.created_at).toISOString(),
    };
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const now = new Date().toISOString();
    sqliteDb
      .prepare('UPDATE users SET full_name = ?, updated_at = ? WHERE id = ?')
      .run(fullName, now, userId);
    return findUserById(userId);
  }

  throw new Error('Database is unavailable.');
}

export async function updateUserPassword(userId: string, passwordHash: string): Promise<boolean> {
  if (activeEngine === 'neon-postgresql' && pool) {
    const res = await pool.query(
      'UPDATE users SET password_hash = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2',
      [passwordHash, userId]
    );
    return (res.rowCount ?? 0) > 0;
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const now = new Date().toISOString();
    const info = sqliteDb
      .prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?')
      .run(passwordHash, now, userId);
    return Number(info.changes) > 0;
  }

  throw new Error('Database is unavailable.');
}

export async function deleteUserAccount(userId: string): Promise<boolean> {
  for (const [id, entry] of guestMemoryScans.entries()) {
    if (entry.ownerUserId === userId) {
      guestMemoryScans.delete(id);
    }
  }

  if (activeEngine === 'neon-postgresql' && pool) {
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('DELETE FROM scans WHERE user_id = $1', [userId]);
      await client.query('DELETE FROM security_events WHERE user_id = $1', [userId]);
      await client.query('DELETE FROM incidents WHERE user_id = $1', [userId]);
      await client.query('DELETE FROM awareness_progress WHERE user_id = $1', [userId]);
      const del = await client.query('DELETE FROM users WHERE id = $1', [userId]);
      await client.query('COMMIT');
      return (del.rowCount ?? 0) > 0;
    } catch (e) {
      await client.query('ROLLBACK');
      throw e;
    } finally {
      client.release();
    }
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    sqliteDb.exec('BEGIN');
    try {
      sqliteDb.prepare('DELETE FROM scans WHERE user_id = ?').run(userId);
      sqliteDb.prepare('DELETE FROM security_events WHERE user_id = ?').run(userId);
      sqliteDb.prepare('DELETE FROM incidents WHERE user_id = ?').run(userId);
      sqliteDb.prepare('DELETE FROM awareness_progress WHERE user_id = ?').run(userId);
      const info = sqliteDb.prepare('DELETE FROM users WHERE id = ?').run(userId);
      sqliteDb.exec('COMMIT');
      return Number(info.changes) > 0;
    } catch (e) {
      try {
        sqliteDb.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure
      }
      throw e;
    }
  }

  throw new Error('Database is unavailable.');
}

export async function getUserPreferences(userId: string): Promise<UserPreferences> {
  if (activeEngine === 'neon-postgresql' && pool) {
    const res = await pool.query('SELECT theme FROM user_preferences WHERE user_id = $1', [userId]);
    const theme = res.rows[0]?.theme === 'dark' ? 'dark' : 'light';
    return { theme };
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const row = sqliteDb
      .prepare('SELECT theme FROM user_preferences WHERE user_id = ?')
      .get(userId) as { theme?: string } | undefined;
    return { theme: row?.theme === 'dark' ? 'dark' : 'light' };
  }

  return { theme: 'light' };
}

export async function upsertUserPreferences(userId: string, prefs: UserPreferences): Promise<UserPreferences> {
  const theme: 'light' | 'dark' = prefs.theme === 'dark' ? 'dark' : 'light';

  if (activeEngine === 'neon-postgresql' && pool) {
    await pool.query(
      `INSERT INTO user_preferences (id, user_id, theme, updated_at)
       VALUES ($1, $2, $3, CURRENT_TIMESTAMP)
       ON CONFLICT (user_id)
       DO UPDATE SET theme = EXCLUDED.theme, updated_at = CURRENT_TIMESTAMP`,
      [crypto.randomUUID(), userId, theme]
    );
    return { theme };
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const now = new Date().toISOString();
    sqliteDb
      .prepare(
        `INSERT INTO user_preferences (id, user_id, theme, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT (user_id)
         DO UPDATE SET theme = excluded.theme, updated_at = excluded.updated_at`
      )
      .run(crypto.randomUUID(), userId, theme, now);
    return { theme };
  }

  throw new Error('Database is unavailable.');
}

export async function createSession(sessionId: string, userId: string, tokenHash: string, expiresAt: Date): Promise<void> {
  if (activeEngine === 'neon-postgresql' && pool) {
    await pool.query(
      'INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)',
      [sessionId, userId, tokenHash, expiresAt]
    );
    return;
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    sqliteDb
      .prepare('INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)')
      .run(sessionId, userId, tokenHash, expiresAt.toISOString());
    return;
  }

  throw new Error('Database is unavailable.');
}

export async function getSessionUser(tokenHash: string): Promise<UserProfile | null> {
  if (activeEngine === 'neon-postgresql' && pool) {
    const res = await pool.query(
      `SELECT u.id, u.email, u.full_name, u.created_at
       FROM sessions s
       JOIN users u ON s.user_id = u.id
       WHERE s.token_hash = $1 AND s.expires_at > CURRENT_TIMESTAMP`,
      [tokenHash]
    );
    const row = res.rows[0];
    if (!row) return null;
    return {
      id: row.id,
      email: row.email,
      fullName: row.full_name,
      createdAt: new Date(row.created_at).toISOString(),
    };
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const nowIso = new Date().toISOString();
    const row = sqliteDb
      .prepare(
        `SELECT u.id, u.email, u.full_name, u.created_at
         FROM sessions s
         JOIN users u ON s.user_id = u.id
         WHERE s.token_hash = ? AND s.expires_at > ?`
      )
      .get(tokenHash, nowIso) as
      | { id: string; email: string; full_name: string | null; created_at: string }
      | undefined;
    if (!row) return null;
    return {
      id: row.id,
      email: row.email,
      fullName: row.full_name,
      createdAt: row.created_at,
    };
  }

  return null;
}

export async function deleteSession(tokenHash: string): Promise<void> {
  if (activeEngine === 'neon-postgresql' && pool) {
    await pool.query('DELETE FROM sessions WHERE token_hash = $1', [tokenHash]);
    return;
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    sqliteDb.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
  }
}

export async function recordSecurityEvent(
  userId: string | null,
  eventType: string,
  ipAddress: string | null,
  userAgent: string | null,
  details: Record<string, unknown>
): Promise<void> {
  if (activeEngine === 'neon-postgresql' && pool) {
    try {
      await pool.query(
        `INSERT INTO security_events (id, user_id, event_type, ip_address, user_agent, details)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [crypto.randomUUID(), userId, eventType, ipAddress, userAgent, JSON.stringify(details)]
      );
    } catch (e) {
      console.warn('[Linkora DB] Could not record security event:', e instanceof Error ? e.message : 'Unknown error');
    }
    return;
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    try {
      sqliteDb
        .prepare(
          `INSERT INTO security_events (id, user_id, event_type, ip_address, user_agent, details)
           VALUES (?, ?, ?, ?, ?, ?)`
        )
        .run(crypto.randomUUID(), userId, eventType, ipAddress, userAgent, JSON.stringify(details));
    } catch (e) {
      console.warn('[Linkora DB] Could not record security event:', e instanceof Error ? e.message : 'Unknown error');
    }
  }
}

// ============================================================================
// Incident Response Persistence (Strict Owner-Scoped Authorization)
// ============================================================================

function parseJsonField<T>(val: unknown, fallback: T): T {
  if (val === null || val === undefined) return fallback;
  if (typeof val !== 'string') return val as T;
  try {
    return JSON.parse(val) as T;
  } catch {
    return fallback;
  }
}

function mapIncidentRow(row: Record<string, unknown>): IncidentRecord {
  return {
    id: String(row.id),
    userId: String(row.user_id),
    title: String(row.title),
    category: String(row.category) as IncidentCategory,
    severity: String(row.severity) as IncidentSeverity,
    status: String(row.status) as IncidentStatus,
    occurredAt: String(row.occurred_at),
    affectedAsset: String(row.affected_asset),
    description: String(row.description),
    evidenceNotes: String(row.evidence_notes || ''),
    evidenceFiles: parseJsonField<IncidentEvidenceAttachment[]>(row.evidence_files, []),
    completedSteps: parseJsonField<number[]>(row.completed_steps, []),
    timeline: parseJsonField<IncidentTimelineEntry[]>(row.timeline, []),
    createdAt:
      row.created_at instanceof Date
        ? row.created_at.toISOString()
        : String(row.created_at || new Date().toISOString()),
    updatedAt:
      row.updated_at instanceof Date
        ? row.updated_at.toISOString()
        : String(row.updated_at || new Date().toISOString()),
  };
}

export interface IncidentFilterOptions {
  status?: IncidentStatus | 'all';
  severity?: IncidentSeverity | 'all';
  search?: string;
}

export async function listUserIncidents(
  userId: string,
  filters: IncidentFilterOptions = {}
): Promise<IncidentRecord[]> {
  const status = filters.status && filters.status !== 'all' ? filters.status : null;
  const severity = filters.severity && filters.severity !== 'all' ? filters.severity : null;
  const search = filters.search?.trim() || '';

  if (activeEngine === 'neon-postgresql' && pool) {
    const conditions: string[] = ['user_id = $1'];
    const params: unknown[] = [userId];

    if (status) {
      params.push(status);
      conditions.push(`status = $${params.length}`);
    }
    if (severity) {
      params.push(severity);
      conditions.push(`severity = $${params.length}`);
    }
    if (search) {
      params.push(`%${search}%`);
      conditions.push(
        `(title ILIKE $${params.length} OR affected_asset ILIKE $${params.length} OR description ILIKE $${params.length})`
      );
    }

    const res = await pool.query(
      `SELECT * FROM incidents WHERE ${conditions.join(' AND ')} ORDER BY updated_at DESC LIMIT 100`,
      params
    );
    return res.rows.map((r) => mapIncidentRow(r));
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const conditions: string[] = ['user_id = ?'];
    const params: Array<string> = [userId];

    if (status) {
      conditions.push('status = ?');
      params.push(status);
    }
    if (severity) {
      conditions.push('severity = ?');
      params.push(severity);
    }
    if (search) {
      const like = `%${search.toLowerCase()}%`;
      conditions.push(
        '(LOWER(title) LIKE ? OR LOWER(affected_asset) LIKE ? OR LOWER(description) LIKE ?)'
      );
      params.push(like, like, like);
    }

    const rows = sqliteDb
      .prepare(`SELECT * FROM incidents WHERE ${conditions.join(' AND ')} ORDER BY updated_at DESC LIMIT 100`)
      .all(...params) as Array<Record<string, unknown>>;
    return rows.map((r) => mapIncidentRow(r));
  }

  return [];
}

export async function getUserIncidentById(incidentId: string, userId: string): Promise<IncidentRecord | null> {
  if (activeEngine === 'neon-postgresql' && pool) {
    const res = await pool.query('SELECT * FROM incidents WHERE id = $1 AND user_id = $2', [incidentId, userId]);
    if (res.rows.length === 0) return null;
    return mapIncidentRow(res.rows[0]);
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const row = sqliteDb
      .prepare('SELECT * FROM incidents WHERE id = ? AND user_id = ?')
      .get(incidentId, userId) as Record<string, unknown> | undefined;
    if (!row) return null;
    return mapIncidentRow(row);
  }

  return null;
}

export async function createIncidentRecord(incident: IncidentRecord): Promise<IncidentRecord> {
  if (activeEngine === 'neon-postgresql' && pool) {
    const res = await pool.query(
      `INSERT INTO incidents (
        id, user_id, title, category, severity, status, occurred_at, affected_asset,
        description, evidence_notes, evidence_files, completed_steps, timeline, created_at, updated_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
      RETURNING *`,
      [
        incident.id,
        incident.userId,
        incident.title,
        incident.category,
        incident.severity,
        incident.status,
        incident.occurredAt,
        incident.affectedAsset,
        incident.description,
        incident.evidenceNotes,
        JSON.stringify(incident.evidenceFiles),
        JSON.stringify(incident.completedSteps),
        JSON.stringify(incident.timeline),
        new Date(incident.createdAt),
        new Date(incident.updatedAt),
      ]
    );
    return mapIncidentRow(res.rows[0]);
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    sqliteDb
      .prepare(
        `INSERT INTO incidents (
          id, user_id, title, category, severity, status, occurred_at, affected_asset,
          description, evidence_notes, evidence_files, completed_steps, timeline, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        incident.id,
        incident.userId,
        incident.title,
        incident.category,
        incident.severity,
        incident.status,
        incident.occurredAt,
        incident.affectedAsset,
        incident.description,
        incident.evidenceNotes,
        JSON.stringify(incident.evidenceFiles),
        JSON.stringify(incident.completedSteps),
        JSON.stringify(incident.timeline),
        incident.createdAt,
        incident.updatedAt
      );
    return incident;
  }

  throw new Error('Database is unavailable.');
}

export async function updateIncidentRecord(
  incidentId: string,
  userId: string,
  updates: Partial<
    Pick<
      IncidentRecord,
      'severity' | 'status' | 'evidenceNotes' | 'evidenceFiles' | 'completedSteps' | 'timeline'
    >
  >
): Promise<IncidentRecord | null> {
  const existing = await getUserIncidentById(incidentId, userId);
  if (!existing) return null;

  const merged: IncidentRecord = {
    ...existing,
    ...updates,
    updatedAt: new Date().toISOString(),
  };

  if (activeEngine === 'neon-postgresql' && pool) {
    const res = await pool.query(
      `UPDATE incidents
       SET severity = $1,
           status = $2,
           evidence_notes = $3,
           evidence_files = $4,
           completed_steps = $5,
           timeline = $6,
           updated_at = $7
       WHERE id = $8 AND user_id = $9
       RETURNING *`,
      [
        merged.severity,
        merged.status,
        merged.evidenceNotes,
        JSON.stringify(merged.evidenceFiles),
        JSON.stringify(merged.completedSteps),
        JSON.stringify(merged.timeline),
        new Date(merged.updatedAt),
        incidentId,
        userId,
      ]
    );
    if (res.rows.length === 0) return null;
    return mapIncidentRow(res.rows[0]);
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const info = sqliteDb
      .prepare(
        `UPDATE incidents
         SET severity = ?,
             status = ?,
             evidence_notes = ?,
             evidence_files = ?,
             completed_steps = ?,
             timeline = ?,
             updated_at = ?
         WHERE id = ? AND user_id = ?`
      )
      .run(
        merged.severity,
        merged.status,
        merged.evidenceNotes,
        JSON.stringify(merged.evidenceFiles),
        JSON.stringify(merged.completedSteps),
        JSON.stringify(merged.timeline),
        merged.updatedAt,
        incidentId,
        userId
      );
    if (Number(info.changes) === 0) return null;
    return merged;
  }

  throw new Error('Database is unavailable.');
}

export async function deleteIncidentRecord(incidentId: string, userId: string): Promise<boolean> {
  if (activeEngine === 'neon-postgresql' && pool) {
    const res = await pool.query('DELETE FROM incidents WHERE id = $1 AND user_id = $2 RETURNING id', [
      incidentId,
      userId,
    ]);
    return (res.rowCount ?? 0) > 0;
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const info = sqliteDb
      .prepare('DELETE FROM incidents WHERE id = ? AND user_id = ?')
      .run(incidentId, userId);
    return Number(info.changes) > 0;
  }

  return false;
}

// ============================================================================
// Cyber Awareness Progress Persistence
// ============================================================================

export async function getUserAwarenessProgress(userId: string): Promise<AwarenessProgressState> {
  if (activeEngine === 'neon-postgresql' && pool) {
    const res = await pool.query(
      'SELECT completed_topics, quiz_results, completed_scenarios, updated_at FROM awareness_progress WHERE user_id = $1',
      [userId]
    );
    const row = res.rows[0];
    if (!row) {
      return { completedTopicIds: [], quizResults: {}, completedScenarioIds: [] };
    }
    return {
      completedTopicIds: (row.completed_topics as AwarenessProgressState['completedTopicIds']) || [],
      quizResults: (row.quiz_results as AwarenessProgressState['quizResults']) || {},
      completedScenarioIds: (row.completed_scenarios as string[]) || [],
      updatedAt: row.updated_at ? new Date(row.updated_at).toISOString() : undefined,
    };
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    const row = sqliteDb
      .prepare('SELECT completed_topics, quiz_results, completed_scenarios, updated_at FROM awareness_progress WHERE user_id = ?')
      .get(userId) as
      | {
          completed_topics?: string;
          quiz_results?: string;
          completed_scenarios?: string;
          updated_at?: string;
        }
      | undefined;
    if (!row) {
      return { completedTopicIds: [], quizResults: {}, completedScenarioIds: [] };
    }
    return {
      completedTopicIds: parseJsonField(row.completed_topics, []),
      quizResults: parseJsonField(row.quiz_results, {}),
      completedScenarioIds: parseJsonField(row.completed_scenarios, []),
      updatedAt: row.updated_at,
    };
  }

  return { completedTopicIds: [], quizResults: {}, completedScenarioIds: [] };
}

export async function saveUserAwarenessProgress(
  userId: string,
  progress: AwarenessProgressState
): Promise<AwarenessProgressState> {
  const now = new Date().toISOString();

  if (activeEngine === 'neon-postgresql' && pool) {
    await pool.query(
      `INSERT INTO awareness_progress (user_id, completed_topics, quiz_results, completed_scenarios, updated_at)
       VALUES ($1, $2, $3, $4, CURRENT_TIMESTAMP)
       ON CONFLICT (user_id)
       DO UPDATE SET
         completed_topics = EXCLUDED.completed_topics,
         quiz_results = EXCLUDED.quiz_results,
         completed_scenarios = EXCLUDED.completed_scenarios,
         updated_at = CURRENT_TIMESTAMP`,
      [
        userId,
        JSON.stringify(progress.completedTopicIds),
        JSON.stringify(progress.quizResults),
        JSON.stringify(progress.completedScenarioIds),
      ]
    );
    return { ...progress, updatedAt: now };
  }

  if (activeEngine === 'local-sqlite' && sqliteDb) {
    sqliteDb
      .prepare(
        `INSERT INTO awareness_progress (user_id, completed_topics, quiz_results, completed_scenarios, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT (user_id)
         DO UPDATE SET
           completed_topics = excluded.completed_topics,
           quiz_results = excluded.quiz_results,
           completed_scenarios = excluded.completed_scenarios,
           updated_at = excluded.updated_at`
      )
      .run(
        userId,
        JSON.stringify(progress.completedTopicIds),
        JSON.stringify(progress.quizResults),
        JSON.stringify(progress.completedScenarioIds),
        now
      );
    return { ...progress, updatedAt: now };
  }

  throw new Error('Database is unavailable.');
}
