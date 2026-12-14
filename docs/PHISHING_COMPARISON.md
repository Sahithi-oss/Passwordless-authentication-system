# Phishing-Resistance Comparison: Password Login vs. FIDO2/WebAuthn Passkey Login

> **Honest Scope Statement:** All results below come from a **controlled simulation on local demo accounts** executed against the local Demo Relying Party (`http://localhost:8081`) and the local educational phishing lab (`http://localhost.evil.test:8082`, bound strictly to `127.0.0.1`). No real websites, real brand names, or real user credentials were used.

---

## 1. Methodology

To directly compare traditional password-based login against FIDO2/WebAuthn passkey login under identical conditions:

1. **Dual-Method Relying Party (`demo-rp`, `http://localhost:8081`)**:
   - Supports both **BCrypt password login** (`/api/password/register`, `/api/password/login`, with 5-attempt lockout returning HTTP `429`) and **Yubico FIDO2/WebAuthn ES256 passkey login** (`/api/register/*`, `/api/login/*`) on the same user account.
   - Persists users in PostgreSQL `demo_rp_users` and public-key credentials (credential ID, COSE public key, signature counter, transports, backup flags, timestamps — never private keys) in `demo_rp_credentials` (`database/demo-rp-schema.sql`).
   - Logs every WebAuthn verification step (`CHALLENGE_ISSUED`, `CHALLENGE_CHECK`, `ORIGIN_CHECK`, `RPID_CHECK`, `FLAGS_CHECK`, `SIGNATURE_CHECK`, `COUNTER_CHECK`) so failures state their exact cause.
2. **Simulated Attacker Lab (`phishing-lab`, `127.0.0.1:8082`)**:
   - Clearly labelled educational demo site mimicking the Demo RP login layout, accessed via a distinct origin (`http://localhost.evil.test:8082` using Chromium's `--host-resolver-rules=MAP localhost.evil.test 127.0.0.1`).
   - Hard-coded target allowlist permits requests **only** to `http://localhost:8081` (refusing any other target with HTTP `403`).
3. **Automated 20-Trial Experiment Runner (`e2e/phishing-comparison.spec.js`)**:
   - Executes 6 attack scenarios across **20 independent trials per scenario** (120 fresh demo accounts total) and records machine-readable output in `e2e/results/phishing-comparison.json`, tabular output in `e2e/results/phishing-comparison.md`, and visual evidence in `docs/test-evidence/phish-01..03.png`.

---

## 2. Experimental Results (20 Trials per Scenario)

| # | Attack Attempted | Trials | Password Login Result | Passkey (FIDO2/WebAuthn) Result | Observed Evidence |
| :---: | :--- | :---: | :--- | :--- | :--- |
| 1 | **Phishing page capture** (`http://localhost.evil.test:8082`) | 20 | **20/20 compromised** (attacker captured & logged in) | **0/20 compromised** (20/20 blocked) | Variant 1 blocked (`SecurityError`: RP ID not a valid suffix of domain); Variant 2 blocked (no credential for `localhost.evil.test`); Variant 3 rejected (`HTTP 400: origin mismatch`) — see `docs/test-evidence/phish-01-attacker-password.png`, `phish-02-attacker-passkey-variants.png` |
| 2 | **Real-time relay of challenge with attacker origin** | 20 | **20/20 compromised** (password replayed to `localhost:8081`) | **0/20 compromised** (20/20 rejected) | `HTTP 400: Passkey verification failed: origin mismatch (expected http://localhost:8081, got http://localhost.evil.test:8082)` |
| 3 | **Credential reuse across two demo sites** | 20 | **20/20 compromised** (shared password accepted across sites) | **0/20 compromised** (20/20 rejected) | `HTTP 400: Passkey verification failed: RP ID mismatch` |
| 4 | **Stolen-database simulation** (offline wordlist on weak demo passwords) | 20 | **20/20 cracked** from 10-word demo wordlist | **0/20 cracked** (public keys only in DB; nothing to crack) | PostgreSQL `demo_rp_users.password_hash` BCrypt hashes matched demo wordlist; `demo_rp_credentials` contains only `public_key_cose` |
| 5 | **Replay of a captured authentication payload** | 20 | **20/20 succeeded** (static password payload reusable) | **0/20 succeeded** (20/20 rejected) | Reused challenge → `HTTP 400 (used or unknown challenge)`; stale counter → `HTTP 400 (signature counter replay detected)` |
| 6 | **Repeated wrong guesses** (online brute-force / rate limit) | 20 | **0/20 guessed**; lockout (`HTTP 429`) triggered on **20/20** accounts after 5 wrong guesses | **0/20 forged** (20/20 rejected cryptographically) | 5th wrong password → `HTTP 429 (Too many failed password attempts. Account temporarily locked.)`; forged passkey → `HTTP 400` |

---

## 3. Threat Model

- **Adversary Capabilities Modeled**:
  - Hosts a visually convincing lookalike login site on an attacker-controlled origin (`http://localhost.evil.test:8082`).
  - Acts as a real-time Adversary-in-the-Middle (AiTM) relay forwarding live challenges from `http://localhost:8081`.
  - Captures network payloads or compromises a second site where the user reused the same password.
  - Obtains a read-only dump of the Relying Party's database (`demo_rp_users` and `demo_rp_credentials`).
  - Attempts online password guessing or forged WebAuthn assertion submission.
- **Why Passkeys Resist These Attacks**:
  - **Origin & RP ID Binding**: The browser/authenticator cryptographically signs `authenticatorData || SHA-256(clientDataJSON)`, where `authenticatorData` binds `SHA-256(rpId)` and `clientDataJSON` binds the browser-verified `origin`. An attacker on `localhost.evil.test:8082` cannot obtain a valid signature for `http://localhost:8081`.
  - **Asymmetric Per-Site Keys**: Each site receives a distinct ECDSA P-256 key pair; only the public key is stored on the server, eliminating offline password cracking and cross-site credential stuffing.
  - **Single-Use Challenges & Signature Counters**: Each login issues a fresh random challenge that is consumed on first use, and signature counter checks reject replayed assertions.

---

## 4. Limits of the Experiment

- **Local Controlled Simulation**: Tested only against local `http://localhost:8081` and `http://localhost.evil.test:8082` using fresh demo accounts, not live production sites or real user populations.
- **Small Wordlist & Deliberately Weak Demo Passwords**: Scenario 4 intentionally used weak dictionary passwords from a 10-word list to demonstrate that server-side password hashes remain vulnerable to offline cracking if users choose weak passwords, whereas public keys are not secrets. Strong, unique, randomly generated passwords resist small wordlists (though they remain vulnerable to phishing capture in Scenarios 1–2).
- **Single-Account Rate Limiting**: Scenario 6 tests per-account lockout (5 failed attempts); real deployments also need IP/distributed rate limiting to resist low-and-slow password spraying across many accounts.

---

## 5. Limits of Passkeys (What Passkeys Do NOT Solve)

Passkeys eliminate phishing and credential reuse at the authentication boundary, but they are **not** a silver bullet:

1. **Device Malware / Session Hijacking**: Malware running on the user's endpoint (or a malicious browser extension with access to authenticated tabs) can hijack session cookies *after* a legitimate passkey login completes, or interact directly with an unlocked browser session.
2. **Weak Account-Recovery Fallbacks**: If a website allows password reset, SMS OTP, or email magic-link fallback alongside passkeys, an attacker can bypass passkey phishing resistance by targeting the weaker recovery flow.
3. **Stolen Unlocked Device / Compromised Master Password**: If an attacker gains physical access to an already-unlocked device (or learns the AegisKey vault master password on a synced profile), they can approve ceremonies until the device/vault is locked or credentials are revoked.
4. **Lost Access Without Recovery Plan**: In a zero-knowledge vault like AegisKey, losing the master password permanently locks access to synced passkeys unless the user retains another registered authenticator or recovery method on the Relying Party.

---

## 6. References to Check

- **W3C Web Authentication (WebAuthn) Specification**: *Web Authentication: An API for accessing Public Key Credentials* (W3C Recommendation, Level 2 / Level 3 Working Draft) — https://www.w3.org/TR/webauthn/
- **FIDO Alliance Documentation**: *FIDO2 / Passkeys Overview & Security Architecture* — https://fidoalliance.org/passkeys/
- **NIST Special Publication 800-63B**: *Digital Identity Guidelines: Authentication and Lifecycle Management* (phishing-resistant authenticators & AAL3 guidance) — https://pages.nist.gov/800-63-3/sp800-63b.html
