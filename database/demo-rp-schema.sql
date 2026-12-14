-- =============================================================================
-- Demo Relying Party (http://localhost:8081) — PostgreSQL Schema Migration
-- Safe to re-run (idempotent CREATE TABLE IF NOT EXISTS / CREATE INDEX IF NOT EXISTS)
-- Separate from AegisKey's own tables (users, vault_meta, vault_credentials, etc.)
-- =============================================================================

CREATE TABLE IF NOT EXISTS demo_rp_users (
    id                      UUID         PRIMARY KEY,
    username                VARCHAR(255) NOT NULL UNIQUE,
    display_name            VARCHAR(150) NOT NULL,
    user_handle             VARCHAR(255) NOT NULL UNIQUE,
    password_hash           VARCHAR(255),
    failed_login_attempts   INTEGER      NOT NULL DEFAULT 0,
    locked_until            TIMESTAMPTZ,
    created_at              TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_password_login_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_demo_rp_users_username ON demo_rp_users (username);
CREATE INDEX IF NOT EXISTS idx_demo_rp_users_handle ON demo_rp_users (user_handle);

-- Stores ONLY public keys and WebAuthn metadata — NEVER private keys.
CREATE TABLE IF NOT EXISTS demo_rp_credentials (
    id                  UUID         PRIMARY KEY,
    user_id             UUID         NOT NULL REFERENCES demo_rp_users(id) ON DELETE CASCADE,
    credential_id       VARCHAR(512) NOT NULL UNIQUE,
    public_key_cose     TEXT         NOT NULL,
    signature_counter   BIGINT       NOT NULL DEFAULT 0,
    transports          VARCHAR(255),
    backup_eligible     BOOLEAN      NOT NULL DEFAULT FALSE,
    backup_state        BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at        TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_demo_rp_credentials_user_id ON demo_rp_credentials (user_id);
CREATE INDEX IF NOT EXISTS idx_demo_rp_credentials_cred_id ON demo_rp_credentials (credential_id);
