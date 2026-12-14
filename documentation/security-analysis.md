# Security Analysis & Threat Mitigation Model

## 1. Threat Model & Mitigations Implemented

| Threat / Attack Vector | Traditional Password Impact | FIDO2 / WebAuthn Mitigation in This Project |
| :--- | :--- | :--- |
| **Real-Time Phishing / AitM Proxy** | High — Attacker captures password & MFA token on lookalike domain. | **Mitigated**: Browser binds `window.origin` in `clientDataJSON` and authenticator hashes `rpId` (`SHA-256(rpId)`). `WebAuthnConfig` enforces strict origin and RP ID validation via Yubico `RelyingParty`. |
| **Replay Attack (Intercepted Assertion)** | High — Captured password can be replayed indefinitely. | **Mitigated**: `ChallengeCeremonyStore` generates a 256-bit `SecureRandom` challenge per ceremony with a 300s TTL and removes it atomically on first verification (`ConcurrentHashMap.remove`). Reused challenges are rejected immediately. |
| **Server Database Breach** | High — Offline GPU cracking against leaked password hashes. | **Mitigated**: `credentials` table stores only COSE-encoded public keys (`public_key`). Private keys never leave the user's device. Fallback passwords use adaptive **BCrypt (cost factor 12)**. |
| **Biometric Privacy Leak** | N/A | **Mitigated**: Zero biometric templates, fingerprints, or facial data are ever accessed by the browser or transmitted to the backend. Local biometric verification unlocks the device private key locally and sets only a 1-bit `UV` (User Verified) boolean flag in `authenticatorData`. |
| **Cloned Authenticator Detection** | N/A | **Mitigated**: `RelyingParty` is configured with `.validateSignatureCounter(true)`. On each assertion, the monotonic `signature_counter` is verified and updated in PostgreSQL. |
| **Cross-Account Credential Tampering (IDOR)** | Medium | **Mitigated**: `WebAuthnService.deleteCredential` and `updateCredentialName` verify `credential.getUser().getId().equals(authenticatedUserId)` before any mutation. |
| **Session Fixation & Hijacking** | Medium | **Mitigated**: `SessionAuthHelper` rotates the session ID upon login (`request.changeSessionId()`), configures `HttpOnly: true`, `SameSite: Lax`, and invalidates the session on `POST /api/auth/logout`. |
| **Brute-Force / Challenge Flooding** | High | **Mitigated**: `RateLimitingFilter` enforces a sliding-window per-IP rate limit on all `POST /api/auth/**` requests, returning `429 Too Many Requests`. |

---

## 2. Password vs. Passkey Comprehensive Comparison

### 2.1 Authentication Process
- **Password**: User types a shared secret string; backend executes `BCryptPasswordEncoder.matches()` (4,096 key expansion rounds) and compares the resulting digest against `users.password_hash`.
- **Passkey**: Backend issues a 32-byte random challenge via `POST /api/auth/login/options`; browser calls `navigator.credentials.get()`; hardware/platform authenticator signs `authenticatorData || SHA-256(clientDataJSON)` using its ECDSA P-256 private key; backend verifies the signature using the stored COSE public key via Yubico `RelyingParty.finishAssertion()`.

### 2.2 Security Properties
- **Password**: Symmetric shared secret; security depends on human-chosen entropy and never reusing passwords across sites.
- **Passkey**: Asymmetric 256-bit elliptic-curve cryptography (`ES256` / `secp256r1` or `RS256`); unique keypair generated per Relying Party (`rpId`).

### 2.3 Phishing Resistance
- **Password**: Phishable via domain spoofing, homograph domains, or reverse-proxy Adversary-in-the-Middle (AitM) toolkits.
- **Passkey**: Cryptographically bound to `origin` (`http://localhost:5173` in local dev, `https://<domain>` in production) and `rpId`. Even if a user is tricked into visiting `https://evil-phishing.example.com`, the authenticator will not see a matching `rpId` credential, and any forged origin in `clientDataJSON` is rejected by `RelyingParty.finishAssertion()`.

### 2.4 Replay Resistance
- **Password**: Static secret across logins.
- **Passkey**: Fresh 256-bit challenge per ceremony, atomic single-use consumption in `ChallengeCeremonyStore`, 5-minute challenge TTL, and monotonic `signature_counter` validation.

### 2.5 Database Exposure Risks
- **Password**: If `users.password_hash` is exfiltrated, attackers can run offline dictionary/brute-force attacks against weak passwords.
- **Passkey**: Exfiltrating `credentials.public_key` gives attackers only public keys, which cannot be inverted to recover the private key (Elliptic Curve Discrete Logarithm Problem).

### 2.6 Login Time
- **Password**: Intentionally slow server-side verification (~200–350 ms per login for BCrypt cost 12) + 5–15 seconds of human typing.
- **Passkey**: Fast server-side ECDSA verification (~1–5 ms per login) + instant biometric/PIN gesture (~1–2 seconds).

### 2.7 User Experience
- **Password**: Cognitive burden of remembering complex passwords and typing on mobile keyboards.
- **Passkey**: Native biometric/PIN unlock with automatic multi-factor equivalence (`UP` + `UV` flags).

### 2.8 Recovery and Lost-Device Limitations
- **Password**: Can be typed on any device without prior device enrollment.
- **Passkey**: If a user loses a device holding a single-device passkey (`backupEligible = false`), they must either authenticate with a backup security key (e.g., YubiKey), use synced passkeys (`backupEligible = true`), or use a secure account recovery fallback. Our implementation prevents accidental lockout by ensuring users cannot delete their last passkey if no recovery password hash is present.
