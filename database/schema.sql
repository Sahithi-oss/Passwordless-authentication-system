-- =============================================================================
-- AegisKey — Passwordless Authentication System Using FIDO2 / WebAuthn
-- & Website Vault Organizer
-- PostgreSQL Database Schema (Compatible with Yubico java-webauthn-server)
-- =============================================================================
-- SECURITY NOTICE:
-- 1. This schema NEVER stores private keys, biometric templates, fingerprints,
--    facial recognition data, or external website passwords.
-- 2. 'credentials' stores only COSE public keys and metadata for AegisKey login.
-- 3. 'website_vault' stores user-organized external website account records only.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. USERS TABLE
CREATE TABLE IF NOT EXISTS users (
    id              UUID PRIMARY KEY,
    email           VARCHAR(255) NOT NULL UNIQUE,
    display_name    VARCHAR(120) NOT NULL,
    user_handle     VARCHAR(128) NOT NULL UNIQUE,
    password_hash   VARCHAR(255) NOT NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);
CREATE INDEX IF NOT EXISTS idx_users_user_handle ON users (user_handle);

-- 2. CREDENTIALS TABLE (Real FIDO2 / WebAuthn Public Key Credentials for AegisKey)
CREATE TABLE IF NOT EXISTS credentials (
    id                  UUID PRIMARY KEY,
    user_id             UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id       VARCHAR(512) NOT NULL UNIQUE,
    public_key          TEXT         NOT NULL,
    signature_counter   BIGINT       NOT NULL DEFAULT 0,
    transports          VARCHAR(255),
    backup_eligible     BOOLEAN      NOT NULL DEFAULT FALSE,
    backup_state        BOOLEAN      NOT NULL DEFAULT FALSE,
    uv_initialized      BOOLEAN      NOT NULL DEFAULT FALSE,
    aaguid              VARCHAR(128),
    display_name        VARCHAR(150) NOT NULL,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at        TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_credentials_user_id ON credentials (user_id);
CREATE INDEX IF NOT EXISTS idx_credentials_credential_id ON credentials (credential_id);

-- 3. WEBSITE VAULT TABLE (External Website Account & Passkey Readiness Organizer)
CREATE TABLE IF NOT EXISTS website_vault (
    id                      UUID PRIMARY KEY,
    user_id                 UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    website_name            VARCHAR(150) NOT NULL,
    website_url             VARCHAR(500) NOT NULL,
    allowed_domain          VARCHAR(255),
    email                   VARCHAR(255) NOT NULL,
    category                VARCHAR(60)  NOT NULL,
    passkey_status          VARCHAR(60)  NOT NULL,
    security_settings_url   VARCHAR(500),
    created_at              TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE website_vault ADD COLUMN IF NOT EXISTS allowed_domain VARCHAR(255);
ALTER TABLE website_vault ADD COLUMN IF NOT EXISTS security_settings_url VARCHAR(500);

CREATE INDEX IF NOT EXISTS idx_website_vault_user_id ON website_vault (user_id);
CREATE INDEX IF NOT EXISTS idx_website_vault_status ON website_vault (user_id, passkey_status);
CREATE INDEX IF NOT EXISTS idx_website_vault_domain ON website_vault (user_id, allowed_domain);

-- 3B. WEBSITE-SPECIFIC CREDENTIAL RECORDS TABLE
-- Tracks per-website WebAuthn credential lifecycle and non-sensitive public credential references
-- observed from genuine Relying Party ceremonies via the AegisKey Chrome Extension.
-- NEVER stores third-party private keys or forged credentials.
CREATE TABLE IF NOT EXISTS website_credentials (
    id                      UUID PRIMARY KEY,
    website_vault_id        UUID         NOT NULL UNIQUE REFERENCES website_vault(id) ON DELETE CASCADE,
    user_id                 UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_status       VARCHAR(60)  NOT NULL DEFAULT 'Not Registered',
    credential_id_ref       VARCHAR(512),
    rp_id                   VARCHAR(255),
    relying_party_origin    VARCHAR(500),
    transports              VARCHAR(255),
    integration_mode        VARCHAR(80)  NOT NULL DEFAULT 'RP_EXTENSION_OBSERVER',
    failure_reason          VARCHAR(500),
    created_at              TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at            TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_website_credentials_user_id ON website_credentials (user_id);
CREATE INDEX IF NOT EXISTS idx_website_credentials_vault_id ON website_credentials (website_vault_id);
CREATE INDEX IF NOT EXISTS idx_website_credentials_status ON website_credentials (user_id, credential_status);

-- 4. SECURITY ACTIVITY TABLE (Audit Log of Authentication, Passkey, and Vault Events)
CREATE TABLE IF NOT EXISTS security_activity (
    id              UUID PRIMARY KEY,
    user_id         UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    event_type      VARCHAR(80)  NOT NULL,
    description     VARCHAR(500) NOT NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_security_activity_user_id ON security_activity (user_id, created_at DESC);

-- 5. ZERO-KNOWLEDGE ENCRYPTED VAULT METADATA (PBKDF2 Salt + Key Check Ciphertext Only)
CREATE TABLE IF NOT EXISTS vault_meta (
    user_id         UUID         PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    kdf_salt        VARCHAR(255) NOT NULL,
    kdf_iterations  INTEGER      NOT NULL,
    key_check_blob  TEXT         NOT NULL,
    key_check_iv    VARCHAR(128) NOT NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 6. ZERO-KNOWLEDGE ENCRYPTED VAULT CREDENTIALS (AES-256-GCM Ciphertext Only — Never Plaintext Keys)
CREATE TABLE IF NOT EXISTS vault_credentials (
    id              UUID         PRIMARY KEY,
    user_id         UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    rp_id           VARCHAR(255) NOT NULL,
    credential_id   VARCHAR(512) NOT NULL,
    display_name    VARCHAR(255) NOT NULL,
    nickname        VARCHAR(150),
    encrypted_blob  BYTEA        NOT NULL,
    iv              BYTEA        NOT NULL,
    sign_count      BIGINT       NOT NULL DEFAULT 0,
    device_label    VARCHAR(150),
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at    TIMESTAMPTZ,
    CONSTRAINT uq_vault_credentials_user_cred UNIQUE (user_id, credential_id)
);

CREATE INDEX IF NOT EXISTS idx_vault_credentials_user_id ON vault_credentials (user_id);
CREATE INDEX IF NOT EXISTS idx_vault_credentials_user_rp ON vault_credentials (user_id, rp_id);

-- 5. INITIAL DEMO ACCOUNTS (Real BCrypt Cost-12 Hashes)
INSERT INTO users (id, email, display_name, user_handle, password_hash, created_at)
VALUES (
    'a1b2c3d4-e5f6-4a5b-8c9d-0e1f2a3b4c5d',
    'student@crypto.edu',
    'Sahithi Gunturu',
    'c2FoaXRoaS1kZW1vLXdlYmF1dGhuLXVzZXItaGFuZGxlLTAx',
    crypt('CryptoPass#2026', gen_salt('bf', 12)),
    CURRENT_TIMESTAMP
)
ON CONFLICT (email) DO NOTHING;

INSERT INTO users (id, email, display_name, user_handle, password_hash, created_at)
VALUES (
    'b2c3d4e5-f6a7-4b6c-9d0e-1f2a3b4c5d6e',
    'ada@university.edu',
    'Ada Lovelace',
    'YWRhLWxvdmVsYWNlLXdlYmF1dGhuLXVzZXItaGFuZGxlLTAy',
    crypt('StrongSecret#2026', gen_salt('bf', 12)),
    CURRENT_TIMESTAMP
)
ON CONFLICT (email) DO NOTHING;
