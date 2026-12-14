# Comprehensive Test Cases & Manual Browser Testing Guide

## 1. Automated Backend Test Cases (JUnit 5 + Mockito + Spring MockMvc)

Location:
- [PasswordlessAuthIntegrationTest.java](file:///c:/Users/SAHITHI%20GUNTURU/OneDrive/Desktop/Sem%207/Crypto/crypto%20project/backend/src/test/java/com/fido2/auth/PasswordlessAuthIntegrationTest.java)
- [WebAuthnServiceMockitoTest.java](file:///c:/Users/SAHITHI%20GUNTURU/OneDrive/Desktop/Sem%207/Crypto/crypto%20project/backend/src/test/java/com/fido2/auth/WebAuthnServiceMockitoTest.java)

| Test ID | Test Case | Endpoint / Component | Expected Result |
| :--- | :--- | :--- | :--- |
| **BT-01** | User registration succeeds | `POST /api/auth/register` | HTTP `201 Created`, user persisted in database, session created |
| **BT-02** | Duplicate email is rejected | `POST /api/auth/register` | HTTP `409 Conflict` with clear error message |
| **BT-03** | Passwords are hashed | `UserService.registerUser` | Stored `password_hash` starts with `$2a$12$` (BCrypt cost 12); plaintext never stored |
| **BT-04** | Valid password login succeeds | `POST /api/auth/login` | HTTP `200 OK`, `authenticated: true`, `authMethod: "PASSWORD"` |
| **BT-05** | Incorrect password is rejected | `POST /api/auth/login` | HTTP `401 Unauthorized`, generic invalid credentials error |
| **BT-06** | Valid WebAuthn registration is accepted | `POST /api/auth/register/options` + `POST /api/auth/register/verify` | HTTP `201 Created`, COSE P-256 public key verified by Yubico `RelyingParty` and persisted |
| **BT-07** | Invalid registration response is rejected | `POST /api/auth/register/verify` | HTTP `400 Bad Request` when `clientDataJSON` challenge is tampered |
| **BT-08** | Valid WebAuthn login succeeds | `POST /api/auth/login/options` + `POST /api/auth/login/verify` | HTTP `200 OK`, ECDSA signature verified by Yubico `RelyingParty`, `authMethod: "FIDO2_PASSKEY"`, counter incremented |
| **BT-09** | Invalid signature is rejected | `POST /api/auth/login/verify` | HTTP `401 Unauthorized` when ECDSA assertion signature bytes are modified |
| **BT-10** | Expired challenge is rejected | `POST /api/auth/login/verify` | HTTP `400 Bad Request` (`WebAuthn authentication challenge has expired`) |
| **BT-11** | Reused challenge is rejected (Replay protection) | `POST /api/auth/login/verify` | Second submission of the same `ceremonyId` / assertion returns HTTP `400 Bad Request` |
| **BT-12** | Wrong origin is rejected (Phishing protection) | `POST /api/auth/login/verify` | Assertion signed for `https://evil-phishing.example.com` is rejected with HTTP `401 Unauthorized` |
| **BT-13** | Unauthorized credential deletion is rejected | `DELETE /api/credentials/{id}` | User B attempting to delete User A's passkey receives HTTP `401 Unauthorized` |
| **BT-14** | Logout invalidates the session | `POST /api/auth/logout` | Session is invalidated; subsequent `GET /api/auth/me` returns HTTP `401 Unauthorized` |
| **BT-15** | Mockito ownership & lockout protection | `WebAuthnService.deleteCredential` | Verifies cross-user deletion rejection and prevents deleting last passkey if account lacks a recovery password hash |

---

## 2. Automated Frontend Test Cases (Vitest + React Testing Library)

Location:
- [App.test.jsx](file:///c:/Users/SAHITHI%20GUNTURU/OneDrive/Desktop/Sem%207/Crypto/crypto%20project/frontend/src/__tests__/App.test.jsx)

| Test ID | Test Case | Component / Flow | Expected Result |
| :--- | :--- | :--- | :--- |
| **FT-01** | Registration form validation | `RegisterPage` | Rejects mismatched or short passwords before making network requests |
| **FT-02** | Login form validation | `LoginPage` | Requires email and password fields when submitting password login |
| **FT-03** | API error handling | `LoginPage` | Displays server error alert (`Invalid email address or password`) on HTTP 401 |
| **FT-04** | Passkey registration flow | `PasskeyRegisterCard` | Converts base64url challenge & user handle to `ArrayBuffer`, invokes `navigator.credentials.create()`, serializes response to base64url, and posts to `/api/auth/register/verify` |
| **FT-05** | Passkey login flow | `LoginPage` | Converts base64url challenge & `allowCredentials` to `ArrayBuffer`, invokes `navigator.credentials.get()`, posts assertion to `/api/auth/login/verify`, and redirects to `/dashboard` |
| **FT-06** | Dashboard access control | `ProtectedRoute` / `DashboardPage` | Unauthenticated visitors navigating to `/dashboard` are redirected to `/login` |
| **FT-07** | Credential management | `ManagePasskeysPage` | Lists registered passkeys, prompts for confirmation before deletion, and invokes `DELETE /api/credentials/{id}` |

---

## 3. Manual Browser Testing Instructions (Using Real or Virtual WebAuthn Authenticators)

### Option A: Testing with Built-in Platform Authenticator (Windows Hello / Touch ID / Face ID)
1. Ensure PostgreSQL, the Spring Boot backend (`http://localhost:8080`), and the React frontend (`http://localhost:5173`) are running.
2. Open **Google Chrome** or **Microsoft Edge** at `http://localhost:5173`.
3. Click **Register Account**, enter your name, email, and password, keep **"Register a FIDO2 Passkey immediately"** checked, and click **Create Account**.
4. Your operating system will display the native **Windows Hello / Touch ID** prompt. Complete the biometric or PIN verification.
5. Verify that you land on `/dashboard` and see your new passkey listed under **Registered Authenticators**.
6. Click **Secure Logout**, then on `/login` enter your email and click **Sign in with Passkey**.
7. Complete the biometric/PIN prompt and verify that your dashboard displays **`AUTHENTICATED VIA FIDO2 PASSKEY`** along with the measured ECDSA verification latency in milliseconds.

### Option B: Testing with Chrome DevTools Virtual Authenticator (No Hardware Required)
1. Open `http://localhost:5173` in Chrome or Edge.
2. Press `F12` to open **Developer Tools** -> click the **More tools (`⋮`)** menu -> select **WebAuthn**.
3. Check **"Enable virtual authenticator environment"**.
4. Under **New authenticator**, set:
   - **Protocol**: `ctap2`
   - **Transport**: `internal` (or `usb`)
   - Check **Supports resident keys** and **Supports user verification**
5. Click **Add**.
6. Now test **Passkey Registration**, **Passkey Login**, and **Manage Passkeys -> Remove Passkey** in the UI; Chrome's virtual CTAP2 authenticator will perform real P-256 cryptographic key generation and signing and display the resident credentials in the DevTools WebAuthn panel.

---

## 4. Procedure to Measure Login Time (Password vs. Passkey)

1. Register an account and enroll at least one passkey.
2. Log out and sign in 5 times using **Sign in with Password** on `/login`.
3. Log out and sign in 5 times using **Sign in with Passkey** on `/login`.
4. Navigate to `/dashboard` or query `GET http://localhost:8080/api/auth/comparison`.
5. The application records exact nanosecond server verification times (`System.nanoTime()`) for both BCrypt (`2^12` rounds) and Yubico ECDSA P-256 signature verification, as well as end-to-end client ceremony duration (`performance.now()`).
