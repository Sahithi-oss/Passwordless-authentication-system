# AegisKey — Architecture & Security Specification

AegisKey is a **zero-knowledge Passkey Provider** (similar in architecture to Bitwarden or 1Password passkey providers) built with a Chrome Manifest V3 extension, a Spring Boot + PostgreSQL backend, a React dashboard, and a standalone WebAuthn Demo Relying Party.

---

## 1. System Overview

```mermaid
flowchart LR
    RP["External Website / Demo RP\n(http://localhost:8081)"]
    EXT_MAIN["Extension MAIN World\nwebauthn-interceptor.js"]
    EXT_ISO["Extension ISOLATED World\ncontent.js (128-bit Nonce Bridge)"]
    EXT_BG["Extension Service Worker\nbackground.js + authenticator.js + vault-crypto.js"]
    EXT_UI["Extension UI\npopup.html + approval.html"]
    DASH["AegisKey React Dashboard\n(http://localhost:5173)"]
    API["AegisKey Spring Boot Backend\n(http://localhost:8080)"]
    DB[("PostgreSQL\nfido2_auth_db")]

    RP <-->|"navigator.credentials\ncreate() / get()"| EXT_MAIN
    EXT_MAIN <-->|"window.postMessage\n(per-page 128-bit nonce)"| EXT_ISO
    EXT_ISO <-->|"chrome.runtime.sendMessage\n(browser-verified sender.tab.url)"| EXT_BG
    EXT_BG <-->|"User approval &\nmaster password unlock"| EXT_UI
    EXT_BG <-->|"HTTPS/HTTP Cookie Session\nCiphertext-only /api/vault/*"| API
    DASH <-->|"Email + Password Auth\nMetadata /api/vault/* & /api/websites"| API
    API <-->|"JPA / JDBC\nBYTEA ciphertext + IV"| DB
```

### Component Responsibilities

| Component | Location | Port / Runtime | Responsibility |
| :--- | :--- | :--- | :--- |
| **Chrome MV3 Extension** | `browser-extension/` | Chrome Extension | Intercepts WebAuthn ceremonies on external sites, generates ES256 (P-256) keys, signs assertions, derives the 256-bit vault key via PBKDF2-SHA256, encrypts/decrypts private keys with AES-256-GCM, and syncs ciphertext to the backend. |
| **AegisKey Backend** | `backend/` | `http://localhost:8080` | Manages user accounts (BCrypt cost-12), HttpOnly session authentication, zero-knowledge encrypted vault storage (`/api/vault/*`), Website Vault entries (`/api/websites`), and Security Activity audit logs (`/api/security-activity`). |
| **PostgreSQL Database** | `database/schema.sql` | `localhost:5432` (`fido2_auth_db`) | Persists `users`, `vault_meta`, `vault_credentials` (`BYTEA` ciphertext + IV), `website_vault`, `website_credentials`, and `security_activity`. |
| **AegisKey Dashboard** | `frontend/` | `http://localhost:5173` | React + Vite web UI authenticated with **email + password only**. Lists synced passkey metadata (`My Passkeys`), supports inline rename and confirmed delete, shows honest `Vault Status`, tracks `Website Vault` readiness, and displays `Security Activity`. Never holds or requests private keys. |
| **Demo Relying Party** | `demo-rp/` | `http://localhost:8081` | Independent Spring Boot WebAuthn RP (`rpId = "localhost"`, `origin = "http://localhost:8081"`) powered by Yubico `webauthn-server-core:2.6.0` with local JSON persistence (`demo-rp-data.json`) to verify real ES256 passkey ceremonies end-to-end. |

---

## 2. Authentication Architecture

AegisKey enforces a strict separation between **dashboard authentication** and **passkeys for external websites**:

1. **AegisKey Dashboard (`http://localhost:5173`)**:
   - Users register and sign in using **email + password** (`POST /api/auth/register`, `POST /api/auth/login`).
   - Passwords are hashed server-side with **BCrypt (cost 12)**.
   - Authentication state is maintained via a server-side `HttpSession` cookie (`SameSite=Lax`, `HttpOnly`).
   - The extension explicitly excludes `http://localhost:5173/*` and `http://127.0.0.1:5173/*` from `content_scripts` in `browser-extension/manifest.json` so the dashboard is never intercepted.
2. **External Websites (e.g., Demo RP `http://localhost:8081`)**:
   - Passkeys exist **only** for external Relying Parties and are created, stored (encrypted), and used solely through the AegisKey Chrome Extension.

---

## 3. WebAuthn Interception & Security Bridge

```mermaid
sequenceDiagram
    participant Page as Website (MAIN World)
    participant Int as webauthn-interceptor.js (MAIN)
    participant Iso as content.js (ISOLATED)
    participant BG as background.js (Service Worker)
    participant Pop as approval.html (Popup)

    Page->>Int: navigator.credentials.create() / get()
    Int->>Iso: postMessage({ channel, nonce, type, options })
    Iso->>BG: chrome.runtime.sendMessage({ type, options })
    Note over BG: Reads ONLY sender.tab.url (browser-verified)<br/>Validates RP ID against origin
    BG->>Pop: chrome.windows.create(approval.html)
    alt Vault is locked
        Pop->>BG: Unlock with Master Password (PBKDF2 -> keyCheck)
    end
    Pop->>BG: User approves ceremony (or selects account)
    Note over BG: Decrypts private key in memory<br/>Generates ES256 key / signs assertion<br/>Encrypts secret & syncs ciphertext to server
    BG-->>Iso: Serialized PublicKeyCredential
    Iso-->>Int: postMessage({ channel, nonce, response })
    Int-->>Page: Reconstructed PublicKeyCredential instance
```

Key security properties of the interception layer:
- **Two-World Isolation**: `webauthn-interceptor.js` runs in the `MAIN` world at `document_start` (`all_frames: false`) to wrap `navigator.credentials.create` and `navigator.credentials.get` and reconstruct `instanceof PublicKeyCredential` responses. `content.js` runs in the `ISOLATED` world and bridges messages to `background.js`.
- **Per-Page 128-Bit Nonce**: On initialization, a random 128-bit cryptographic nonce is shared once across the bridge so untrusted page scripts cannot spoof extension responses.
- **Browser-Verified Origin Binding**: `background.js` **never trusts** an origin or hostname sent by the page. It exclusively reads `sender.tab.url` provided by Chrome and passes it to `validateRpIdForOrigin()` in `browser-extension/authenticator.js`.
- **RP ID Validation Rules**:
  - Requires `https://` (or `http://localhost` / `http://127.0.0.1` for local development).
  - For `localhost` / `127.0.0.1`, requires exact hostname match (blocking `http://127.0.0.1:8081` from claiming `rpId = "localhost"`).
  - Rejects bare TLDs and common public suffixes (`com`, `co.uk`, `org`, `io`, etc.) and lookalike domains (`evil-google.com` or `google.com.attacker.com` claiming `google.com`).
  - Blocked attempts are reported to `POST /api/vault/activity` as `DOMAIN_MISMATCH_BLOCKED`.
- **Graceful Fallback & Cancellation**: Supports `AbortSignal` (`AbortError`), `mediation: "conditional"`, and user decline (`NotAllowedError`), falling back to native browser WebAuthn when appropriate.

---

## 4. Cryptographic Design

### 4.1 WebAuthn ES256 Authenticator (`browser-extension/authenticator.js`)

Implemented with the browser's native **WebCrypto API**:

- **Key Algorithm**: ECDSA over NIST P-256 with SHA-256 (`ES256`, COSE algorithm `-7`).
- **Credential ID**: 32 cryptographically random bytes (`crypto.getRandomValues`), Base64URL-encoded.
- **Canonical CBOR `COSE_Key` (77 bytes)**:
  - `{ 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x (32B), -3: y (32B) }`
- **Registration `authenticatorData` (164 bytes)**:
  - `SHA-256(rpId)` (32B) `||` flags `0x5d` (`UP | UV | BE | BS | AT`) (1B) `||` `signCount` (`0`, 4B big-endian) `||` `AAGUID` (16 zero bytes) `||` `credIdLen` (`32`, 2B big-endian) `||` `credentialId` (32B) `||` `COSE_Key` (77B).
- **Attestation Object**: CBOR map `{ "fmt": "none", "attStmt": {}, "authData": bstr }`.
- **Authentication `authenticatorData` (37 bytes)**:
  - `SHA-256(rpId)` (32B) `||` flags `0x1d` (`UP | UV | BE | BS`) (1B) `||` incremented `signCount` (4B big-endian).
- **Signature Encoding**:
  - Signs `authenticatorData || SHA-256(clientDataJSON)` with `ECDSA` (`SHA-256`).
  - Converts WebCrypto's 64-byte IEEE P1363 `(r || s)` output to **ASN.1 DER** (`SEQUENCE { INTEGER r, INTEGER s }` with `0x00` positive-integer padding when MSB is set) for strict compatibility with Yubico `webauthn-server-core` and standard WebAuthn Relying Parties.
- **`excludeCredentials` Enforcement**: Rejects registration with `InvalidStateError` if a matching `(rpId, credentialId)` already exists in the vault.

### 4.2 Zero-Knowledge Encrypted Vault (`browser-extension/vault-crypto.js`)

- **Master Password Policy**: Minimum 10 characters with an interactive strength meter (`Too short` / `Weak` / `Fair` / `Good` / `Strong`). The master password **never** leaves the extension.
- **Key Derivation (KDF)**:
  - **PBKDF2-HMAC-SHA256** with **600,000 iterations** (enforced floor `>= 600,000`) and a random **16-byte salt** (`kdfSalt`).
  - Outputs a **256-bit AES-GCM** `CryptoKey`.
- **Key Check Verification**:
  - On vault creation, the extension encrypts a fixed sentinel payload (`{ check: "AEGISKEY_VAULT_KEY_CHECK_V1" }`) using AES-256-GCM with a fresh 12-byte IV (`keyCheckIv`) to produce `keyCheckBlob`.
  - Unlocking derives the key from the entered master password and attempts AES-GCM decryption of `keyCheckBlob`. Any wrong password fails GCM tag verification without storing or transmitting a password hash.
- **Per-Credential Secret Encryption**:
  - Each credential's sensitive payload (`{ privateKeyJwk, userHandle }`) is encrypted with **AES-256-GCM** using a **fresh random 12-byte IV** on every write.
  - Non-secret listing metadata (`rpId`, `credentialId`, `displayName`, `nickname`, `signCount`, `deviceLabel`, `createdAt`, `updatedAt`, `lastUsedAt`) is stored in plaintext alongside the ciphertext so the extension popup and dashboard can list passkeys and match Relying Party domains while the vault is locked.
- **Ephemeral Unlocked Key & Auto-Lock**:
  - Because MV3 service workers suspend when idle, the unlocked vault key is persisted **only** in `chrome.storage.session` (RAM-only, never written to disk, cleared on browser close) and re-imported as a non-extractable `CryptoKey` on wakeup.
  - A `chrome.alarms` timer auto-locks the vault after a configurable timeout (default **5 minutes**), and a manual **Lock** button immediately wipes `chrome.storage.session`.
- **Zero Secret Logging Invariant**:
  - No `console.*` calls exist in `browser-extension/*.js`, and no `Vault*` backend class logs keys, passwords, signatures, or ciphertext.

---

## 5. Backend Storage, Sync Protocol & Database Schema

### 5.1 REST Endpoints (`/api/vault/*`)

All endpoints require an authenticated AegisKey `HttpSession` (`401 Unauthorized` otherwise) and enforce strict user ownership (`403 Forbidden` on cross-user access):

| Endpoint | Method | Purpose | Security Validation |
| :--- | :--- | :--- | :--- |
| `/api/vault/meta` | `GET` | Returns user's `kdfSalt`, `kdfIterations`, `keyCheckBlob`, `keyCheckIv`, or `initialized: false`. | Authenticated user only. |
| `/api/vault/meta` | `PUT` | Creates or updates vault KDF metadata and key-check ciphertext. | `kdfIterations >= 600000`, salt `16–64B`, IV `12B`, rejects unknown fields (`@JsonAnySetter`) and plaintext JSON keys. |
| `/api/vault/credentials` | `GET` | Lists all encrypted passkeys owned by the authenticated user. | Filtered strictly by `principal.getUserId()`. |
| `/api/vault/credentials/{id}` | `GET` | Fetches a single encrypted passkey by UUID. | Ownership check (`403 Forbidden` if another user's ID). |
| `/api/vault/credentials` | `POST` | Uploads a newly created encrypted passkey (`BYTEA` blob + 12B IV). Records `VAULT_PASSKEY_CREATED`. | Rejects unknown fields (`privateKeyJwk`, `d`, `kty`), plaintext JWK blobs, invalid IV length, and payloads `> 16,384B`. |
| `/api/vault/credentials/{id}` | `PUT` | Updates `nickname`, `deviceLabel`, `signCount`, `lastUsedAt`, and/or re-encrypted `encryptedBlob` + `iv`. Records `VAULT_PASSKEY_USED` when `signCount` or `lastUsedAt` advances. | Ownership check (`403`), requires `encryptedBlob` and `iv` together, enforces ciphertext validation. |
| `/api/vault/credentials/{id}` | `DELETE` | Deletes a passkey from the server. Records `VAULT_PASSKEY_DELETED`. | Ownership check (`403`). |
| `/api/vault/activity` | `POST` | Records allow-listed extension security events (`VAULT_UNLOCKED`, `DOMAIN_MISMATCH_BLOCKED`). | Rejects any event type outside the allow-list (`400`). |

### 5.2 Multi-Device Sync & Offline Queue

- **First Device**: Generates `kdfSalt` + `keyCheckBlob` locally and uploads via `PUT /api/vault/meta`. Newly created passkeys are encrypted locally and uploaded via `POST /api/vault/credentials`.
- **Second Device / Fresh Profile**: Signs in to AegisKey in the extension popup, pulls `GET /api/vault/meta` and `GET /api/vault/credentials`, prompts for the same master password, derives the identical 256-bit key, and unlocks all synced passkeys.
- **Deletions**: Deleting a passkey in either the React Dashboard (`My Passkeys`) or the extension popup removes it from PostgreSQL; the extension reconciles and drops deleted entries on its next sync.
- **Offline Queue & Conflict Resolution**: When the backend is unreachable, mutations are queued in `chrome.storage.local` (`aegis_sync_queue_v1`) and retried on reconnect/sync using **last-write-wins** semantics. The popup displays the `Last synced` timestamp.

### 5.3 PostgreSQL Schema (`database/schema.sql`)

| Table | Purpose | Key Columns |
| :--- | :--- | :--- |
| `users` | AegisKey accounts | `id (UUID PK)`, `email (UNIQUE)`, `display_name`, `user_handle`, `password_hash (BCrypt-12)` |
| `vault_meta` | Zero-knowledge KDF metadata | `user_id (PK/FK)`, `kdf_salt`, `kdf_iterations`, `key_check_blob`, `key_check_iv`, `created_at` |
| `vault_credentials` | Encrypted passkeys | `id (UUID PK)`, `user_id (FK)`, `rp_id`, `credential_id (UNIQUE per user)`, `display_name`, `nickname`, `encrypted_blob (BYTEA)`, `iv (BYTEA)`, `sign_count`, `device_label`, `created_at`, `updated_at`, `last_used_at` |
| `website_vault` | Saved website entries | `id`, `user_id`, `website_name`, `website_url`, `allowed_domain`, `email`, `category`, `passkey_status` |
| `website_credentials` | Per-website passkey lifecycle status | `website_vault_id`, `credential_status`, `credential_id_ref`, `rp_id`, `relying_party_origin`, `last_used_at` |
| `security_activity` | Audit log | `id`, `user_id`, `event_type`, `description`, `created_at` |

---

## 6. Security Model & Threat Mitigations

| Threat | Mitigation |
| :--- | :--- |
| **Phishing / Lookalike Domain** | Extension binds `clientDataJSON.origin` and `rpIdHash` strictly to Chrome's `sender.tab.url`. Mismatched origins (e.g., `http://127.0.0.1:8081` claiming `localhost`) and lookalikes (`evil-google.com`) are blocked and logged as `DOMAIN_MISMATCH_BLOCKED`. |
| **Compromised Backend / Database Dump** | Server stores only AES-256-GCM ciphertext (`BYTEA`), 12-byte IVs, and PBKDF2 salt (600,000 iterations). Private keys (`privateKeyJwk`) and `userHandle` cannot be recovered without the user's master password. |
| **Cross-User Data Access (IDOR)** | Every `/api/vault/*` query and mutation verifies `entity.getUser().getId().equals(authenticatedUserId)`, returning `403 Forbidden` on mismatch. |
| **Accidental Plaintext Key Upload** | `@JsonAnySetter` rejects unknown fields (`privateKeyJwk`, `d`, `kty`, `masterPassword`), and `rejectIfPlaintextJsonKey()` rejects Base64URL payloads that decode to JSON JWK structures. |
| **Malicious Page Spoofing Extension** | `MAIN` ↔ `ISOLATED` bridge authenticates messages with a per-page 128-bit random nonce; `background.js` ignores page-supplied origins. |
| **Replay / Cloned Authenticator** | Single-use challenges in Relying Parties, strict `signCount` increments on every assertion, and `excludeCredentials` duplicate rejection. |
| **Idle Device Exposure** | Unlocked vault key lives only in `chrome.storage.session` (RAM-only) and is cleared on auto-lock timeout or manual Lock. |

### Known Trade-offs & Threat Model Limitations
- **Unencrypted Metadata (Site Names & Usernames)**: Relying Party domains (`rp_id`), website names, account usernames/emails (`display_name`, `email`), nicknames, device labels, and timestamps are stored **unencrypted** in PostgreSQL and `chrome.storage.local` so the dashboard and locked extension can list passkeys and match domains without decrypting the vault. An attacker who compromises the database cannot steal private keys, but *can* see which sites and usernames a user has passkeys for.
- **Unrecoverable Lost Master Password**: Because AegisKey is zero-knowledge—the master password and PBKDF2-derived 256-bit key never leave the extension—**a lost or forgotten master password cannot be recovered or reset** by the server. Encrypted passkeys are permanently inaccessible without the master password.
- **Testing Scope (Demo RP vs. Arbitrary Real Websites)**: End-to-end passkey creation, signing, sync, and phishing checks were verified against the local Demo Relying Party (`http://localhost:8081`). The extension has **not** been tested against arbitrary real-world production websites (such as Gmail, GitHub, or banking sites), which may enforce additional attestation checks, strict CSP/WebAuthn flags, or site-specific flows.
- **Dashboard Lock State**: Because the web dashboard has no access to `chrome.storage.session`, the Overview card intentionally shows `"Vault set up"` / `"Vault not set up"` plus last-synced time rather than claiming to know whether the extension is currently locked or unlocked.
- **Local Development HTTP**: `http://localhost` and `http://127.0.0.1` are allowed by the WebAuthn specification for local testing; all non-localhost origins require `https://`.

---

## 7. Automated Test Coverage & Manual Verification

### Automated Test Suites

| Suite | Command | What It Verifies |
| :--- | :--- | :--- |
| **Frontend & Extension Crypto (Vitest)** | `npm test` in `frontend/` | Real WebCrypto ES256 key generation, 77B COSE_Key CBOR encoding, 164B/37B `authenticatorData`, P1363→DER conversion, real `crypto.subtle.verify` signature validation & tamper rejection, RP ID/origin validation, PBKDF2 (600k iterations), cross-salt key isolation, AES-256-GCM fresh-IV round-trip & ciphertext/IV tamper rejection, session JWK reload, and React Dashboard UI tests. |
| **Backend Integration & Unit (JUnit 5)** | `mvn test` in `backend/` | BCrypt-12 hashing, FIDO2 WebAuthn verification, Website Vault CRUD, `/api/vault/*` auth (`401`), KDF/IV/salt validation (`400`), cross-user isolation (`403`), plaintext JWK / unknown field / oversized payload rejection (`400`), and Security Activity logging. |
| **Demo RP Cryptographic Verification (JUnit 5)** | `mvn test` in `demo-rp/` | Real ECDSA P-256 registration and assertion verification against Yubico `webauthn-server-core`, `signCount` increment, tampered signature rejection (`400`), and wrong-origin (`http://127.0.0.1:8081`) rejection (`400`). |
| **Live API & PostgreSQL Script** | `backend/scripts/verify-phase5.ps1` | Two-user (`userA` / `userB`) live HTTP isolation checks against running Spring Boot + PostgreSQL. |
| **Browser End-to-End (Playwright + Chromium)** | `npx playwright test` in `e2e/` | Full Chrome MV3 extension + Demo RP + Dashboard + PostgreSQL flows (`e2e/phase5.spec.js` and `e2e/phase6.spec.js`), with visual evidence in `docs/test-evidence/`. |

### Manual Verification Steps (Not Fully Automated in Headless CI)

1. **Multi-Minute Auto-Lock Timer Expiration**:
   - Sign in and unlock the vault in the extension popup, set auto-lock to `1` minute, wait 65 seconds without interacting with the extension, and click **Sign in with Passkey** on `http://localhost:8081`.
   - *Expected*: The approval popup prompts for the master password before signing.
2. **Browser Restart Clears `chrome.storage.session`**:
   - Unlock the vault, completely quit Chrome (all windows/processes), reopen Chrome, and open the AegisKey popup.
   - *Expected*: The vault reports **Locked** and requires the master password again.
3. **Offline Queue Recovery Across Network Outage**:
   - Stop the AegisKey backend (`localhost:8080`), create or delete a passkey via the extension, confirm the change works locally and queues in `aegis_sync_queue_v1`, restart the backend, and click **Sync** (or wait for next sync).
   - *Expected*: Queued change propagates to PostgreSQL and appears in the React Dashboard.
4. **Live Third-Party HTTPS Site Interception Check**:
   - Visit a public WebAuthn demo site over `https://` (e.g., `https://webauthn.io`) and trigger passkey registration.
   - *Expected*: AegisKey's approval popup displays the exact HTTPS origin and RP ID, and rejecting the prompt cleanly falls back or returns `NotAllowedError`.
