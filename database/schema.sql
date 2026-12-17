-- CyberShield AI PostgreSQL Schema Reference
-- Managed via SQLAlchemy ORM models and Alembic migrations.

CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(36) PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    full_name VARCHAR(120) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'user',
    preferred_language VARCHAR(5) NOT NULL DEFAULT 'en',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    save_scan_history BOOLEAN NOT NULL DEFAULT TRUE,
    allow_external_intel BOOLEAN NOT NULL DEFAULT FALSE,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_sessions (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    jti VARCHAR(64) NOT NULL UNIQUE,
    refresh_token_hash VARCHAR(128) NOT NULL,
    ip_address VARCHAR(64) NOT NULL DEFAULT 'unknown',
    user_agent VARCHAR(255) NOT NULL DEFAULT '',
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS verification_tokens (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash VARCHAR(128) NOT NULL UNIQUE,
    purpose VARCHAR(32) NOT NULL,
    used BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scan_records (
    id VARCHAR(36) PRIMARY KEY,
    scan_ref VARCHAR(32) NOT NULL UNIQUE,
    user_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
    guest_session_id VARCHAR(64),
    scan_type VARCHAR(24) NOT NULL,
    title VARCHAR(255) NOT NULL,
    input_summary VARCHAR(512) NOT NULL,
    stored_file_path VARCHAR(512),
    file_sha256 VARCHAR(64),
    risk_score INTEGER NOT NULL,
    risk_category VARCHAR(32) NOT NULL,
    confidence_level VARCHAR(16) NOT NULL,
    scam_category VARCHAR(64) NOT NULL,
    summary_en TEXT NOT NULL,
    summary_kn TEXT NOT NULL,
    summary_hi TEXT NOT NULL,
    indicators_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    engines_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommendations_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    ai_analysis_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    uncertainty_notice TEXT NOT NULL DEFAULT '',
    external_intel_used BOOLEAN NOT NULL DEFAULT FALSE,
    saved_by_user BOOLEAN NOT NULL DEFAULT TRUE,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scan_jobs (
    id VARCHAR(36) PRIMARY KEY,
    status VARCHAR(24) NOT NULL DEFAULT 'queued',
    progress INTEGER NOT NULL DEFAULT 0,
    status_message VARCHAR(255) NOT NULL DEFAULT 'Queued',
    scan_type VARCHAR(24) NOT NULL,
    user_id VARCHAR(36),
    scan_record_id VARCHAR(36) REFERENCES scan_records(id) ON DELETE SET NULL,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS community_reports (
    id VARCHAR(36) PRIMARY KEY,
    reporter_user_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
    is_anonymous BOOLEAN NOT NULL DEFAULT TRUE,
    report_type VARCHAR(32) NOT NULL,
    category VARCHAR(64) NOT NULL,
    target_value VARCHAR(512) NOT NULL,
    target_hash VARCHAR(64) NOT NULL,
    description TEXT NOT NULL,
    evidence_notes TEXT NOT NULL DEFAULT '',
    evidence_file_path VARCHAR(512),
    status VARCHAR(24) NOT NULL DEFAULT 'unverified',
    duplicate_of_id VARCHAR(36),
    report_count INTEGER NOT NULL DEFAULT 1,
    moderator_notes TEXT,
    reviewed_by VARCHAR(36),
    reviewed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS verified_contacts (
    id VARCHAR(36) PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    institution_type VARCHAR(32) NOT NULL,
    is_official_government BOOLEAN NOT NULL DEFAULT FALSE,
    phone_number VARCHAR(64),
    toll_free_number VARCHAR(64),
    official_website VARCHAR(255) NOT NULL,
    reporting_portal VARCHAR(255),
    state VARCHAR(80),
    city VARCHAR(80),
    services_description TEXT NOT NULL,
    source_url VARCHAR(255) NOT NULL,
    verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS threat_alerts (
    id VARCHAR(36) PRIMARY KEY,
    title VARCHAR(255) NOT NULL,
    category VARCHAR(64) NOT NULL,
    severity VARCHAR(24) NOT NULL,
    summary TEXT NOT NULL,
    safety_recommendation TEXT NOT NULL,
    source_name VARCHAR(120) NOT NULL,
    source_url VARCHAR(255) NOT NULL,
    is_official BOOLEAN NOT NULL DEFAULT TRUE,
    published_at TIMESTAMPTZ NOT NULL,
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS feedback_entries (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36),
    name VARCHAR(120) NOT NULL,
    email VARCHAR(255),
    topic VARCHAR(32) NOT NULL,
    scan_ref VARCHAR(32),
    message TEXT NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'open',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id VARCHAR(36) PRIMARY KEY,
    actor_user_id VARCHAR(36),
    action VARCHAR(80) NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id VARCHAR(64),
    ip_address VARCHAR(64) NOT NULL DEFAULT 'unknown',
    severity VARCHAR(24) NOT NULL DEFAULT 'info',
    details_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
