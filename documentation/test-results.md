# Testing Report & Verification Template

## 1. Automated Test Suites Overview

| Suite | Tooling | Location | Test Count |
| :--- | :--- | :--- | :--- |
| **Backend Integration & Crypto Verification** | JUnit 5, Spring MockMvc, Yubico `RelyingParty`, Real ECDSA P-256 Virtual Authenticator | [PasswordlessAuthIntegrationTest.java](file:///c:/Users/SAHITHI%20GUNTURU/OneDrive/Desktop/Sem%207/Crypto/crypto%20project/backend/src/test/java/com/fido2/auth/PasswordlessAuthIntegrationTest.java) | 8 comprehensive ceremony tests (covering all 14 required backend criteria) |
| **Backend Service Unit Tests** | JUnit 5, Mockito | [WebAuthnServiceMockitoTest.java](file:///c:/Users/SAHITHI%20GUNTURU/OneDrive/Desktop/Sem%207/Crypto/crypto%20project/backend/src/test/java/com/fido2/auth/WebAuthnServiceMockitoTest.java) | 2 unit tests |
| **Frontend UI & Ceremony Tests** | Vitest, React Testing Library, jsdom | [App.test.jsx](file:///c:/Users/SAHITHI%20GUNTURU/OneDrive/Desktop/Sem%207/Crypto/crypto%20project/frontend/src/__tests__/App.test.jsx) | 7 frontend tests |

---

## 2. How to Run the Automated Tests

### Backend Tests (JUnit 5 + Mockito)
```powershell
cd backend
& "$env:USERPROFILE\.m2\wrapper\dists\apache-maven-3.9.12-bin\5nmfsn99br87k5d4ajlekdq10k\apache-maven-3.9.12\bin\mvn.cmd" test
```

### Frontend Tests (Vitest + React Testing Library)
```powershell
cd frontend
npm install
npm test
```

---

## 3. Empirical Login Timing Recording Table

After starting the application and logging in with both Password and Passkey, query `GET http://localhost:8080/api/auth/comparison` or view the **Live Server Benchmark** panel on `/dashboard` to record your machine's exact measurements:

| Metric | Traditional Password (`BCrypt` cost 12) | FIDO2 / WebAuthn Passkey (`ES256` P-256) |
| :--- | :--- | :--- |
| **Server Cryptographic Verification Time (ms)** | Measured live via `/api/auth/comparison` (`passwordAvgVerifyMs`) | Measured live via `/api/auth/comparison` (`passkeyAvgVerifyMs`) |
| **Client End-to-End Ceremony Time (ms)** | Measured live in toast notification (`clientRoundTripMs`) | Measured live in toast notification (`clientRoundTripMs`) |
| **Database Secret Exposure Risk** | Password hash stored (`$2a$12$...`) | Zero shared secrets (COSE Public Key only) |
| **Phishing Resistance (`evil-phishing.example.com`)** | Vulnerable | Cryptographically rejected (`HTTP 401`) |
| **Challenge Replay Protection** | N/A | Atomic one-time challenge consumption (`HTTP 400`) |
