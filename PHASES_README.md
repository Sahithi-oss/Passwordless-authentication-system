# AegisKey — Complete Phase-by-Phase Workflow Guide (Phases 1–7)

This guide documents the end-to-end workflow, key files, and verification steps for every phase of **AegisKey**, from the standalone Demo Relying Party (Phase 1) through Tests & Documentation (Phase 7).

---                                                                                                                                              

## High-Level Progression

```mermaid
flowchart TD
    P1["Phase 1: Demo Relying Party\n(Spring Boot + Yubico on :8081)"] --> P2["Phase 2: WebAuthn Interception\n(MAIN <-> ISOLATED Nonce Bridge + Approval Popup)"]
    P2 --> P3["Phase 3: ES256 WebCrypto Authenticator\n(COSE_Key, authenticatorData, DER Signatures, RP ID Binding)"]
    P3 --> P4["Phase 4: Zero-Knowledge Encrypted Vault\n(PBKDF2-SHA256 600k + AES-256-GCM + Auto-Lock)"]
    P4 --> P5["Phase 5: Backend Storage & Multi-Device Sync\n(PostgreSQL BYTEA + /api/vault/* + Offline Queue)"]
    P5 --> P6["Phase 6: React Dashboard UI\n(My Passkeys, Vault Status, Website Vault, Security Activity)"]
    P6 --> P7["Phase 7: Tests & Documentation\n(Crypto Unit, Backend/Demo-RP Integration, ARCHITECTURE.md)"]
```

---

## Running the Full Stack Locally

Before testing the live workflows, start the three services:

| Service | Directory | Command | URL |
| :--- | :--- | :--- | :--- |
| **PostgreSQL** | `database/` | Load `database/schema.sql` into `fido2_auth_db` | `localhost:5432` |
| **AegisKey Backend** | `backend/` | `mvn spring-boot:run` | `http://localhost:8080` |
| **Demo Relying Party** | `demo-rp/` | `mvn spring-boot:run` | `http://localhost:8081` |
| **React Dashboard** | `frontend/` | `npm run dev` | `http://localhost:5173` |
| **Chrome Extension** | `browser-extension/` | Chrome → `chrome://extensions` → **Load unpacked** | Chrome Toolbar |

---

## Phase 1 — Standalone Demo Relying Party (`demo-rp/`)

### Objective
Provide an independent, standards-compliant FIDO2/WebAuthn Relying Party on `http://localhost:8081` (RP ID `localhost`) using Yubico `webauthn-server-core` so real passkey registration and login ceremonies can be tested end-to-end.

### Workflow
1. User opens `http://localhost:8081` and enters a username/email and display name.
2. Page calls `POST /api/register/options` → Demo RP generates a cryptographic challenge and `PublicKeyCredentialCreationOptions` with `rp.id = "localhost"`.
3. Browser executes `navigator.credentials.create({ publicKey })`.
4. Page sends the resulting credential to `POST /api/register/verify` → Yubico `RelyingParty.finishRegistration()` verifies the attestation, extracts the COSE P-256 public key, persists it to `demo-rp-data.json`, and creates a Demo RP session.
5. For sign-in, page calls `POST /api/login/options` → `navigator.credentials.get({ publicKey })` → `POST /api/login/verify` → Yubico verifies the ECDSA signature, origin, challenge, and `signCount`, then authenticates `/api/me`.

### Key Files
- `demo-rp/src/main/java/com/aegiskey/demorp/controller/DemoAuthController.java`
- `demo-rp/src/main/java/com/aegiskey/demorp/service/DemoWebAuthnService.java`
- `demo-rp/src/main/java/com/aegiskey/demorp/service/InMemoryCredentialRepository.java`
- `demo-rp/src/main/resources/static/index.html`

### Verification
- Run `mvn test` in `demo-rp/`.

---

## Phase 2 — Chrome MV3 WebAuthn Interception & Approval Popup

### Objective
Intercept `navigator.credentials.create()` and `navigator.credentials.get()` on external websites (while explicitly excluding the AegisKey Dashboard on `http://localhost:5173/*`), authenticate messages across worlds, and require explicit user approval in a dedicated extension window.

### Workflow
1. `webauthn-interceptor.js` loads at `document_start` in Chrome's `MAIN` world (`all_frames: false`) and wraps `navigator.credentials.create` and `navigator.credentials.get`.
2. `content.js` loads at `document_start` in Chrome's `ISOLATED` world and establishes a per-page **128-bit random nonce** with `webauthn-interceptor.js`.
3. When a website calls `navigator.credentials.create()` or `get()`, the interceptor serializes the options and sends them via `window.postMessage` tagged with the nonce.
4. `content.js` validates the nonce and forwards the request to `background.js` via `chrome.runtime.sendMessage`.
5. `background.js` reads **only** `sender.tab.url` (browser-verified origin), opens `approval.html` via `chrome.windows.create`, and waits for the user to approve or decline.
6. If the user declines or an `AbortSignal` fires, the interceptor rejects with `NotAllowedError` / `AbortError` (or falls back when appropriate).

### Key Files
- `browser-extension/manifest.json`
- `browser-extension/webauthn-interceptor.js`
- `browser-extension/content.js`
- `browser-extension/background.js`
- `browser-extension/approval.html`, `approval.js`, `approval.css`

---

## Phase 3 — WebCrypto ES256 Authenticator Engine

### Objective
Perform real W3C WebAuthn Level 2/3 cryptographic registration and assertion ceremonies inside the extension using the browser's native WebCrypto API.

### Workflow
1. **Strict Origin & RP ID Binding**: `validateRpIdForOrigin(sender.tab.url, requestedRpId)` verifies `https://` (or exact `localhost` / `127.0.0.1`), blocks bare TLDs/public suffixes (`com`, `co.uk`), and rejects lookalike/cross-host spoofing (`http://127.0.0.1:8081` claiming `localhost`).
2. **Registration (`performRegistrationCeremony`)**:
   - Checks `excludeCredentials` and throws `InvalidStateError` on conflict.
   - Generates a fresh **ECDSA P-256 (`ES256`)** key pair and a 32-byte random `credentialId`.
   - Encodes the public key as a canonical 77-byte CBOR `COSE_Key` (`{ 1: 2, 3: -7, -1: 1, -2: x, -3: y }`).
   - Builds the 164-byte `authenticatorData` (`SHA-256(rpId) || flags 0x5d || signCount 0 || 16B zero AAGUID || credIdLen || credId || COSE_Key`) and `"none"` `attestationObject`.
   - Builds `clientDataJSON` bound to the browser-verified origin.
3. **Authentication (`performAssertionCeremony`)**:
   - Supports discoverable/multi-account selection in `approval.html`.
   - Increments `signCount`, builds 37-byte `authenticatorData` (`flags 0x1d`), signs `authenticatorData || SHA-256(clientDataJSON)` with the P-256 private key, and converts the 64-byte IEEE P1363 `(r || s)` signature to **ASN.1 DER**.
4. **Credential Reconstruction**: `webauthn-interceptor.js` reconstructs a genuine `instanceof PublicKeyCredential` object for the relying party page.

### Key Files
- `browser-extension/authenticator.js`
- `browser-extension/matcher.js`
- `frontend/src/__tests__/authenticator.test.js`

---

## Phase 4 — Zero-Knowledge Encrypted Vault

### Objective
Replace plaintext local storage with client-side authenticated encryption so private keys and user handles never exist in plaintext on disk or on any server.

### Workflow
1. **Vault Setup (Master Password)**:
   - User sets a master password (minimum 10 characters, validated with a live strength meter) in `popup.html`.
   - `vault-crypto.js` generates a random **16-byte salt** and runs **PBKDF2-HMAC-SHA256 (600,000 iterations)** to derive a 256-bit AES-GCM vault key.
   - Encrypts a known sentinel (`AEGISKEY_VAULT_KEY_CHECK_V1`) with AES-256-GCM + fresh 12-byte IV (`keyCheckBlob`, `keyCheckIv`) to detect wrong passwords without storing a password hash.
2. **Per-Credential Encryption**:
   - Encrypts `{ privateKeyJwk, userHandle }` with **AES-256-GCM** using a fresh random **12-byte IV** on every write.
   - Keeps non-secret listing fields (`rpId`, `displayName`, timestamps) in plaintext so entries can be listed while locked.
3. **Session Key & Auto-Lock**:
   - Holds the unlocked key **only** in `chrome.storage.session` (RAM-only, survives service worker suspension, wiped on browser close).
   - `chrome.alarms` auto-locks after a configurable timeout (default 5 minutes); manual **Lock** clears `chrome.storage.session` immediately.
4. **Locked-Vault Unlock Gate**:
   - If a website requests a passkey while the vault is locked, `approval.html` prompts for the master password first, verifies `keyCheckBlob`, and aborts with a generic error if incorrect.
5. **Migration & Zero Logging**:
   - Migrates any Phase 3 plaintext entries into encrypted records and deletes plaintext copies. Zero `console.*` statements exist in `browser-extension/*.js`.

### Key Files
- `browser-extension/vault-crypto.js`
- `browser-extension/popup.html`, `popup.js`
- `browser-extension/approval.html`, `approval.js`
- `frontend/src/__tests__/vault-crypto.test.js`

---

## Phase 5 — Backend Ciphertext Storage & Multi-Device Sync

### Objective
Persist encrypted vault metadata and credentials in PostgreSQL so a user can sign in on a second browser profile or fresh install, enter their master password, and use the same passkeys—while the server sees ciphertext only.

### Workflow
1. **Database Schema**: `database/schema.sql` defines `vault_meta` and `vault_credentials` (`encrypted_blob BYTEA`, `iv BYTEA`, unique `(user_id, credential_id)`).
2. **Backend API (`/api/vault/*`)**:
   - All endpoints require an authenticated AegisKey `HttpSession` (`401` otherwise) and enforce strict user ownership (`403 Forbidden` on cross-user access).
   - `@JsonAnySetter` rejects unknown/plaintext fields (`privateKeyJwk`, `d`, `kty`, `masterPassword`), and `VaultService` rejects decoded plaintext JSON JWK blobs, invalid IV sizes (must be 12 bytes), and oversized blobs (`> 16,384` bytes).
   - Mutations automatically log `VAULT_PASSKEY_CREATED`, `VAULT_PASSKEY_USED`, and `VAULT_PASSKEY_DELETED` in `security_activity`; `POST /api/vault/activity` logs `VAULT_UNLOCKED` and `DOMAIN_MISMATCH_BLOCKED`.
3. **Extension Sync & Offline Queue**:
   - **Device 1**: Uploads `vault_meta` and each new encrypted credential to `/api/vault/*`.
   - **Device 2 / Fresh Profile**: Signs in to AegisKey in `popup.html`, pulls `vault_meta` + encrypted credentials, prompts for the master password, derives the same 256-bit key, and unlocks all passkeys.
   - **Offline Queue**: Mutations made while offline are queued in `aegis_sync_queue_v1` and retried on reconnect (last-write-wins). Popup displays `Last synced` time and supports deleting credentials.

### Key Files
- `database/schema.sql`
- `backend/src/main/java/com/fido2/auth/controller/VaultController.java`
- `backend/src/main/java/com/fido2/auth/service/VaultService.java`
- `backend/src/main/java/com/fido2/auth/entity/VaultMeta.java`, `VaultCredential.java`
- `backend/src/main/java/com/fido2/auth/dto/Vault*.java`
- `backend/scripts/verify-phase5.ps1`
- `e2e/phase5.spec.js`

---

## Phase 6 — React Dashboard UI (`frontend/`)

### Objective
Provide a clean, honest web dashboard (authenticated with email + password only) to view synced vault passkeys, rename or delete them, monitor Website Vault status, and audit Security Activity—without ever touching private keys.

### Workflow
1. **Overview**:
   - Displays total synced vault passkeys from `/api/vault/credentials`.
   - Displays an honest **Vault Status** card (`"Vault set up"` / `"Vault not set up"` + last synced time) without claiming to know the extension's local lock state.
2. **My Passkeys**:
   - Lists every synced passkey (`rpId`, `displayName`, `nickname`, created date, last used, device label).
   - Supports inline **Rename** (`PUT /api/vault/credentials/{id}`) persisting across reloads.
   - Supports **Delete** with a confirmation step (`DELETE /api/vault/credentials/{id}`); the extension drops the deleted credential on its next sync.
3. **Website Vault**:
   - Shows honest statuses (`Not Registered`, `Registration Pending`, `Registered`, `Authentication Available`).
   - For the supported Demo RP (`localhost:8081`), **Create Passkey** marks the entry `Registration Pending`, opens `http://localhost:8081`, and shows the guided prompt (*"Click the site's own Register passkey button, then approve in AegisKey."*).
4. **Security Activity**:
   - Renders readable badges and timestamps for `Passkey Created`, `Passkey Used`, `Passkey Deleted`, `Vault Unlocked`, and `Blocked Domain Mismatch`.

### Key Files
- `frontend/src/pages/DashboardPage.jsx`
- `frontend/src/components/SecurityActivitySection.jsx`
- `frontend/src/components/WebsiteVaultSection.jsx`
- `frontend/src/services/api.js`
- `e2e/phase6.spec.js`

---

## Phase 7 — Automated Tests & Architecture Documentation

### Objective
Verify real cryptographic behavior (not just mocked success paths), backend isolation/validation, and Demo RP verification, and document the complete architecture accurately.

### Workflow & Commands

| Layer | Command | Coverage |
| :--- | :--- | :--- |
| **Extension Crypto & Frontend UI** | `cd frontend && npm test && npm run build` | 21 Vitest tests: real `crypto.subtle.verify` ECDSA P-256 verification + 1-bit tamper rejection, COSE/DER encoding, RP ID/phishing checks, PBKDF2 600k + cross-salt isolation + AES-256-GCM IV/ciphertext tamper rejection, session JWK reload, React UI tests, and Vite build. |
| **Backend Integration & Unit** | `cd backend && mvn test` | 19 JUnit 5 tests: BCrypt-12, WebAuthn verification, Website Vault, `/api/vault/*` auth (`401`), KDF/IV/salt validation (`400`), cross-user `403`, plaintext JWK / unknown field / oversized payload rejection (`400`), and Security Activity events. |
| **Demo RP Cryptographic Verification** | `cd demo-rp && mvn test` | 2 JUnit 5 tests: real EC P-256 registration & assertion verified by Yubico, `signCount` increment, tampered signature rejection (`400`), and wrong-origin (`127.0.0.1`) rejection (`400`). |
| **Live API & E2E Suites** | `backend/scripts/verify-phase5.ps1` and `cd e2e && npx playwright test` | 12 live two-user API/DB checks + 14 Playwright Chromium extension/dashboard E2E checks with screenshots in `docs/test-evidence/`. |

### Key Files
- `docs/ARCHITECTURE.md`
- `backend/src/test/java/com/fido2/auth/VaultControllerIntegrationTest.java`
- `frontend/src/__tests__/authenticator.test.js`
- `frontend/src/__tests__/vault-crypto.test.js`
- `demo-rp/src/test/java/com/aegiskey/demorp/DemoRpApplicationTests.java`
