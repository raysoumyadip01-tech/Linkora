-- PhishGuard AI Migration 001: Initial Schema
-- Supports Neon PostgreSQL

CREATE TABLE IF NOT EXISTS users (
  id VARCHAR(36) PRIMARY KEY,
  email VARCHAR(255) UNIQUE NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  full_name VARCHAR(255),
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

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

CREATE TABLE IF NOT EXISTS scan_provider_results (
  id VARCHAR(36) PRIMARY KEY,
  scan_id VARCHAR(36) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  provider_name VARCHAR(64) NOT NULL,
  status VARCHAR(32) NOT NULL,
  raw_data_summary JSONB,
  latency_ms INT,
  created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS email_reports (
  id VARCHAR(36) PRIMARY KEY,
  scan_id VARCHAR(36) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  sender VARCHAR(255),
  subject VARCHAR(500),
  sender_match_status VARCHAR(64),
  links_count INT DEFAULT 0,
  attachments_summary JSONB,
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

-- Indexes for performance and isolation
CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id ON scan_results(scan_id);
CREATE INDEX IF NOT EXISTS idx_security_events_user_id ON security_events(user_id);
