# System Architecture & Cryptographic Ceremony Design

## 1. High-Level System Architecture

```mermaid
flowchart TD
    subgraph Client["Client Device & Browser (Secure Context: localhost / HTTPS)"]
        UI["React 18 + Vite Frontend"]
        WAPI["Browser WebAuthn API (navigator.credentials)"]
        AUTH["Hardware / Platform Authenticator (Windows Hello, Touch ID, YubiKey)"]
        UI <-->|"Base64URL <-> ArrayBuffer"| WAPI
        WAPI <-->|"CTAP2 / OS Platform Bridge"| AUTH
    end

    subgraph Server["Java Spring Boot 3 Backend (Port 8080)"]
        SEC["Spring Security Filter Chain + RateLimitingFilter + SessionAuthHelper"]
        CTRL["REST Controllers (AuthController, CredentialController)"]
        USVC["UserService (BCrypt Cost 12 + Telemetry)"]
        WSVC["WebAuthnService (Ceremony Orchestration)"]
        STORE["ChallengeCeremonyStore (TTL + One-Time Atomic Consumption)"]
        YUBI["Yubico java-webauthn-server (RelyingParty)"]
        YREPO["YubicoCredentialRepository Adapter"]

        SEC --> CTRL
        CTRL --> USVC
        CTRL --> WSVC
        WSVC --> STORE
        WSVC --> YUBI
        YUBI --> YREPO
    end

    subgraph DB["PostgreSQL Relational Database (Port 5432)"]
        UTBL[("users Table")]
        CTBL[("credentials Table")]
    end

    UI <-->|"REST JSON + HttpOnly SameSite Session Cookie"| SEC
    USVC <--> UTBL
    WSVC <--> CTBL
    YREPO <--> UTBL
    YREPO <--> CTBL
```

---

## 2. FIDO2 / WebAuthn Passkey Registration Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Browser as React Frontend (Browser)
    participant Auth as Platform/Hardware Authenticator
    participant API as Spring Boot Backend
    participant Yubico as Yubico RelyingParty
    participant DB as PostgreSQL

    User->>Browser: Click "Register a New Passkey"
    Browser->>API: POST /api/auth/register/options (email, credentialName)
    API->>DB: Lookup user & existing credential IDs (excludeCredentials)
    API->>Yubico: relyingParty.startRegistration(...)
    Yubico-->>API: PublicKeyCredentialCreationOptions (256-bit challenge)
    API->>API: ChallengeCeremonyStore.storeRegistrationCeremony(ceremonyId, TTL=300s)
    API-->>Browser: 200 OK { ceremonyId, publicKey }
    Browser->>Browser: Convert challenge & user.id from Base64URL to ArrayBuffer
    Browser->>Auth: navigator.credentials.create({ publicKey })
    Auth->>User: Prompt Biometric / PIN verification
    User-->>Auth: Approve ceremony
    Auth->>Auth: Generate ECDSA P-256 KeyPair; store Private Key in Secure Enclave/TPM
    Auth-->>Browser: PublicKeyCredential (attestationObject, clientDataJSON, rawId)
    Browser->>Browser: Serialize binary ArrayBuffers to Base64URL JSON
    Browser->>API: POST /api/auth/register/verify { ceremonyId, credential }
    API->>API: ChallengeCeremonyStore.consumeRegistrationCeremony() (Atomic one-time removal)
    API->>Yubico: relyingParty.finishRegistration(request, response)
    Yubico->>Yubico: Verify challenge, origin, RP ID hash, UV/UP flags, & COSE public key
    Yubico-->>API: RegistrationResult (keyId, publicKeyCose, signatureCount)
    API->>DB: INSERT INTO credentials (credential_id, public_key, signature_counter, ...)
    API-->>Browser: 201 Created { verified: true, credential, verificationTimeMs }
```

---

## 3. FIDO2 / WebAuthn Passkey Login (Assertion) Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Browser as React Frontend (Browser)
    participant Auth as Platform/Hardware Authenticator
    participant API as Spring Boot Backend
    participant Yubico as Yubico RelyingParty
    participant DB as PostgreSQL

    User->>Browser: Click "Sign in with Passkey"
    Browser->>API: POST /api/auth/login/options { email }
    API->>Yubico: relyingParty.startAssertion(username)
    Yubico->>DB: YubicoCredentialRepository.getCredentialIdsForUsername()
    Yubico-->>API: AssertionRequest (256-bit challenge, allowCredentials)
    API->>API: ChallengeCeremonyStore.storeAuthenticationCeremony(ceremonyId, TTL=300s)
    API-->>Browser: 200 OK { ceremonyId, publicKey }
    Browser->>Browser: Convert challenge & allowCredentials[].id from Base64URL to ArrayBuffer
    Browser->>Auth: navigator.credentials.get({ publicKey })
    Auth->>User: Prompt Biometric / PIN verification
    User-->>Auth: Approve ceremony
    Auth->>Auth: Sign (authenticatorData || SHA-256(clientDataJSON)) using Private Key
    Auth-->>Browser: PublicKeyCredential (authenticatorData, clientDataJSON, signature, userHandle)
    Browser->>Browser: Serialize binary ArrayBuffers to Base64URL JSON
    Browser->>API: POST /api/auth/login/verify { ceremonyId, credential }
    API->>API: ChallengeCeremonyStore.consumeAuthenticationCeremony() (One-time use)
    API->>Yubico: relyingParty.finishAssertion(request, response)
    Yubico->>DB: Lookup stored COSE public key & signature counter
    Yubico->>Yubico: Verify ECDSA signature, challenge, origin, RP ID hash, & counter > oldCounter
    Yubico-->>API: AssertionResult (success: true, username, signatureCount)
    API->>DB: UPDATE credentials SET signature_counter = ?, last_used_at = NOW()
    API->>API: Rotate session ID & bind AuthenticatedSessionUser (FIDO2_PASSKEY)
    API-->>Browser: 200 OK + Set-Cookie: AEGIS_FIDO2_SESSION (HttpOnly, SameSite=Lax)
```

---

## 4. Database Entity-Relationship (ER) Diagram

```mermaid
erDiagram
    USERS ||--o{ CREDENTIALS : "owns (1:N, ON DELETE CASCADE)"

    USERS {
        uuid id PK "Primary Key"
        varchar email UK "Unique Normalized Email"
        varchar display_name "User Full Name"
        varchar user_handle UK "Base64URL 32-Byte WebAuthn User Handle"
        varchar password_hash "BCrypt (2^12) Adaptive Hash"
        timestamptz created_at "Account Creation Timestamp"
    }

    CREDENTIALS {
        uuid id PK "Primary Key"
        uuid user_id FK "References users(id)"
        varchar credential_id UK "Base64URL Credential Identifier"
        text public_key "Base64URL COSE EC2/RSA Public Key"
        bigint signature_counter "Monotonic Authenticator Sign Counter"
        varchar transports "usb, nfc, ble, internal, hybrid"
        boolean backup_eligible "BE Flag (Multi-Device Passkey)"
        boolean backup_state "BS Flag (Currently Backed Up)"
        boolean uv_initialized "UV Flag (User Verification)"
        varchar aaguid "Authenticator Attestation GUID"
        varchar display_name "User-Assigned Authenticator Label"
        timestamptz created_at "Registration Timestamp"
        timestamptz last_used_at "Last Successful Assertion Timestamp"
    }
```
