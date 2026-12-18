-- Linkora Migration 002: User Preferences & History Query Performance
-- Compatible with Neon PostgreSQL

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP;

CREATE TABLE IF NOT EXISTS user_preferences (
  id VARCHAR(36) PRIMARY KEY,
  user_id VARCHAR(36) UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  theme VARCHAR(32) DEFAULT 'light',
  notifications_enabled BOOLEAN DEFAULT false,
  safe_browsing_mode VARCHAR(32) DEFAULT 'strict',
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_user_verdict ON scans(user_id, verdict);
CREATE INDEX IF NOT EXISTS idx_scans_user_type ON scans(user_id, scan_type);
