# REST API Documentation

Base URL (Local Development): `http://localhost:8080/api`

All state-changing authentication sessions use an `HttpOnly`, `SameSite=Lax` cookie named `AEGIS_FIDO2_SESSION`.

---

## 1. User Registration (`POST /api/auth/register`)

Creates a new user account and hashes the password with adaptive BCrypt (strength 12).

### Request Body
```json
{
  "displayName": "Ada Lovelace",
  "email": "ada@example.edu",
  "password": "StrongSecret#2026",
  "confirmPassword": "StrongSecret#2026"
}
```

### Response (`201 Created`)
```json
{
  "authenticated": true,
  "userId": "3f4c8f11-8b2d-4c87-9e3a-9e08d0a1f911",
  "email": "ada@example.edu",
  "displayName": "Ada Lovelace",
  "authMethod": "PASSWORD_REGISTRATION",
  "accountCreatedAt": "2026-11-17T14:30:00Z",
  "loginTimestamp": "2026-11-17T14:30:00Z",
  "verificationTimeMs": 0.0,
  "passkeyCount": 0,
  "message": "Account created successfully. You can now register a FIDO2 passkey."
}
```

### Error Responses
- `400 Bad Request`: Validation error (short password, mismatched confirmation, invalid email)
- `409 Conflict`: Duplicate email address

---

## 2. Password Login (`POST /api/auth/login`)

Authenticates a user with email and password for comparison against passkey login.

### Request Body
```json
{
  "email": "ada@example.edu",
  "password": "StrongSecret#2026"
}
```

### Response (`200 OK`)
```json
{
  "authenticated": true,
  "userId": "3f4c8f11-8b2d-4c87-9e3a-9e08d0a1f911",
  "email": "ada@example.edu",
  "displayName": "Ada Lovelace",
  "authMethod": "PASSWORD",
  "accountCreatedAt": "2026-11-17T14:30:00Z",
  "loginTimestamp": "2026-11-17T14:32:10Z",
  "verificationTimeMs": 248.42,
  "passkeyCount": 1,
  "message": "Signed in with traditional password authentication"
}
```

---

## 3. WebAuthn Registration Options (`POST /api/auth/register/options`)

Generates a cryptographically random 256-bit challenge and W3C `PublicKeyCredentialCreationOptions`.

### Request Body
```json
{
  "email": "ada@example.edu",
  "credentialName": "Windows Hello Passkey",
  "authenticatorAttachment": "platform"
}
```

### Response (`200 OK`)
```json
{
  "ceremonyId": "x8mK1r2pL9q...",
  "rpId": "localhost",
  "expiresInSeconds": 300,
  "publicKey": {
    "rp": {
      "name": "AegisKey FIDO2 Passwordless Auth",
      "id": "localhost"
    },
    "user": {
      "name": "ada@example.edu",
      "displayName": "Ada Lovelace",
      "id": "b7V9kL2..."
    },
    "challenge": "9fK3mP0...",
    "pubKeyCredParams": [
      { "alg": -7, "type": "public-key" },
      { "alg": -8, "type": "public-key" },
      { "alg": -257, "type": "public-key" }
    ],
    "excludeCredentials": [],
    "authenticatorSelection": {
      "authenticatorAttachment": "platform",
      "residentKey": "preferred",
      "userVerification": "preferred"
    },
    "attestation": "none",
    "timeout": 300000
  }
}
```

---

## 4. WebAuthn Registration Verification (`POST /api/auth/register/verify`)

Verifies the browser's `AuthenticatorAttestationResponse` using Yubico `RelyingParty.finishRegistration()` and stores the COSE public key.

### Request Body
```json
{
  "ceremonyId": "x8mK1r2pL9q...",
  "credentialName": "Windows Hello Passkey",
  "credential": {
    "id": "AY2x9...",
    "rawId": "AY2x9...",
    "type": "public-key",
    "response": {
      "attestationObject": "o2NmbXRkbm9uZWdhdXRoRGF0Y...",
      "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIi...",
      "transports": ["internal"]
    },
    "clientExtensionResults": {}
  }
}
```

### Response (`201 Created`)
```json
{
  "verified": true,
  "message": "Passkey registered and verified by Yubico WebAuthn server",
  "verificationTimeMs": 4.18,
  "passkeyCount": 1,
  "credential": {
    "id": "9a12b4c6-1122-3344-5566-778899aabbcc",
    "credentialIdPreview": "AY2x9...k9Q",
    "displayName": "Windows Hello Passkey",
    "signatureCounter": 0,
    "transports": ["internal"],
    "backupEligible": true,
    "backupState": true,
    "uvInitialized": true,
    "aaguid": "00000000000000000000000000000000",
    "createdAt": "2026-11-17T14:35:00Z",
    "lastUsedAt": "2026-11-17T14:35:00Z"
  }
}
```

---

## 5. WebAuthn Login Options (`POST /api/auth/login/options`)

Generates a fresh 256-bit challenge and `PublicKeyCredentialRequestOptions` for signing in with a passkey.

### Request Body
```json
{
  "email": "ada@example.edu"
}
```

### Response (`200 OK`)
```json
{
  "ceremonyId": "q7Wz9...",
  "rpId": "localhost",
  "expiresInSeconds": 300,
  "publicKey": {
    "challenge": "L2p9vR...",
    "timeout": 300000,
    "rpId": "localhost",
    "allowCredentials": [
      {
        "type": "public-key",
        "id": "AY2x9...",
        "transports": ["internal"]
      }
    ],
    "userVerification": "preferred"
  }
}
```

---

## 6. WebAuthn Login Verification (`POST /api/auth/login/verify`)

Verifies the authenticator assertion signature, origin, RP ID hash, challenge, and signature counter using Yubico `RelyingParty.finishAssertion()`.

### Request Body
```json
{
  "ceremonyId": "q7Wz9...",
  "credential": {
    "id": "AY2x9...",
    "rawId": "AY2x9...",
    "type": "public-key",
    "response": {
      "authenticatorData": "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MdAAAAAA",
      "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0Ii...",
      "signature": "MEUCIQDf...",
      "userHandle": "b7V9kL2..."
    },
    "clientExtensionResults": {}
  }
}
```

### Response (`200 OK`)
```json
{
  "authenticated": true,
  "userId": "3f4c8f11-8b2d-4c87-9e3a-9e08d0a1f911",
  "email": "ada@example.edu",
  "displayName": "Ada Lovelace",
  "authMethod": "FIDO2_PASSKEY",
  "accountCreatedAt": "2026-11-17T14:30:00Z",
  "loginTimestamp": "2026-11-17T14:36:12Z",
  "verificationTimeMs": 2.15,
  "passkeyCount": 1,
  "message": "Authenticated via FIDO2 / WebAuthn passkey signature verification"
}
```

---

## 7. Credential Management (`GET /api/credentials` & `DELETE /api/credentials/{id}`)

- `GET /api/credentials`: Returns all credentials owned by the currently authenticated user.
- `DELETE /api/credentials/{id}`: Verifies credential ownership and revokes the passkey. Returns `401 Unauthorized` if another user attempts deletion.

---

## 8. Logout (`POST /api/auth/logout`)

Invalidates the server-side `HttpSession`, clears the Spring Security context, and expires the `AEGIS_FIDO2_SESSION` cookie (`Max-Age=0`).


---

## 9. Website Vault Endpoints (`/api/websites`)

All Website Vault endpoints require an authenticated session and enforce strict user ownership (`user_id` foreign key verification).

- `POST /api/websites`: Creates a new Website Vault record (`websiteName`, `websiteUrl`, `email`, `category`, `passkeyStatus`). Returns `201 Created` with `WebsiteVaultResponse` (including resolved `securitySettingsUrl` for supported providers).
- `GET /api/websites`: Lists all Website Vault entries owned by the authenticated user.
- `GET /api/websites/{id}`: Retrieves a specific Website Vault entry owned by the authenticated user (`401 Unauthorized` if owned by another user).
- `PUT /api/websites/{id}`: Updates a Website Vault entry owned by the authenticated user.
- `DELETE /api/websites/{id}`: Deletes a Website Vault entry owned by the authenticated user.

---

## 10. Dashboard Summary & Security Activity Endpoints

- `GET /api/dashboard/summary`: Returns real PostgreSQL counts for the authenticated user:
  ```json
  {
    "totalWebsitesSaved": 4,
    "totalAegisKeyPasskeysRegistered": 1,
    "websitesPasskeyEnabled": 2,
    "websitesNeedingPasskeySetup": 2,
    "securityEventsCount": 7
  }
  ```
- `GET /api/security/activity`: Returns the authenticated user's security audit log (`USER_REGISTERED`, `LOGIN_SUCCESS`, `LOGIN_FAILED`, `PASSKEY_REGISTERED`, `PASSKEY_AUTHENTICATED`, `PASSKEY_DELETED`, `VAULT_ENTRY_ADDED`, `VAULT_ENTRY_UPDATED`, `VAULT_ENTRY_DELETED`).
