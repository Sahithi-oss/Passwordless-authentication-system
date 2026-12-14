# AegisKey — Zero-Knowledge Passwordless Authentication System (FIDO2 / WebAuthn)

**AegisKey** is a full-stack, zero-knowledge **Passkey Provider** and passwordless authentication system built with a **Chrome Manifest V3 Extension**, **Java Spring Boot 3**, **PostgreSQL**, **React + Vite**, an independent **Demo Relying Party** powered by **Yubico `java-webauthn-server`**, and a local **Phishing-Resistance Comparison Lab**.

---

## Architecture & Services Overview

| Component | Path | Default URL / Port | Purpose |
| :--- | :--- | :--- | :--- |
| **PostgreSQL Database** | `database/` | `localhost:5432` | Stores user accounts, encrypted vault blobs, audit logs, and Demo RP public-key credentials |
| **AegisKey Backend** | `backend/` | `http://localhost:8080` | Spring Boot 3 REST API, BCrypt auth, HttpOnly session management, and zero-knowledge `/api/vault/*` sync |
| **Demo Relying Party** | `demo-rp/` | `http://localhost:8081` | Standalone Yubico WebAuthn RP (`rpId = "localhost"`) supporting passkey registration, login, `signCount` tracking, and password comparison |
| **AegisKey Dashboard** | `frontend/` | `http://localhost:5173` | React 18 + Vite UI for managing `My Passkeys`, `Website Vault`, `Vault Status`, and `Security Activity` |
| **Chrome MV3 Extension** | `browser-extension/` | Chrome (`chrome://extensions`) | Intercepts WebAuthn ceremonies, generates **ES256 (P-256)** passkeys, derives keys via **PBKDF2-SHA256 (600,000 iterations)**, encrypts private keys with **AES-256-GCM**, and syncs ciphertext only |
| **Phishing Lab (Optional)** | `phishing-lab/` | `http://127.0.0.1:8082` | Local educational lab comparing password phishing vs. FIDO2/WebAuthn origin-bound passkey resistance |

---

## 1. Prerequisites

Ensure the following tools are installed on your machine:

- **Java 21+** (tested with JDK 21 / 24) and **Maven 3.9+**
- **Node.js 18+** and **npm**
- **PostgreSQL 16+** (tested with PostgreSQL 16 / 18) **or Docker Desktop** (for `docker-compose.yml`)
- **Google Chrome** (or any Chromium-based browser)

---

## 2. Clone the Repository

```bash
git clone https://github.com/Sahithi-oss/Passwordless-authentication-system.git
cd Passwordless-authentication-system
```

*(Optional)* Copy `.env.example` to `.env` and adjust database credentials if needed:

```powershell
Copy-Item .env.example .env
```

---

## 3. Step-by-Step Setup & Run Guide

Open separate terminals for each service (Steps 2–4) so they run concurrently.

### Step 1 — Start PostgreSQL Database (`localhost:5432`)

Choose **one** of the following options:

#### Option A: Using Docker Compose (Fastest)
```bash
docker compose up -d
```
This starts PostgreSQL 16, creates `fido2_auth_db`, and automatically applies `database/schema.sql`.

*(If you also use the Demo RP password/passkey tables, apply `database/demo-rp-schema.sql` as well.)*

#### Option B: Using the Windows PowerShell Helper Script
```powershell
.\start-db.ps1
```

#### Option C: Manual Local PostgreSQL Setup
```bash
createdb -h localhost -p 5432 -U postgres fido2_auth_db
psql -h localhost -p 5432 -U postgres -d fido2_auth_db -f database/schema.sql
psql -h localhost -p 5432 -U postgres -d fido2_auth_db -f database/demo-rp-schema.sql
```

> **Database Credentials:** By default, the backend and Demo RP read `DB_HOST` (`localhost`), `DB_PORT` (`5432`), `DB_NAME` (`fido2_auth_db`), `DB_USERNAME` (`postgres`), and `DB_PASSWORD`. Set `DB_PASSWORD` in your environment if your local PostgreSQL password differs:
> ```powershell
> $env:DB_PASSWORD="your_postgres_password"
> ```

---

### Step 2 — Start the AegisKey Backend (`http://localhost:8080`)

```powershell
cd backend
mvn spring-boot:run
```
*(On Windows, you can also run `.\start-backend.ps1` from the project root.)*

Wait until you see `Started ... Application` in the terminal.

---

### Step 3 — Start the Demo Relying Party (`http://localhost:8081`)

In a **second terminal**:

```powershell
cd demo-rp
mvn spring-boot:run
```

Once running, open `http://localhost:8081` in Chrome to view the Demo Relying Party.

---

### Step 4 — Start the React + Vite Dashboard (`http://localhost:5173`)

In a **third terminal**:

```powershell
cd frontend
npm install
npm run dev
```
*(On Windows, you can also run `.\start-frontend.ps1` from the project root.)*

Open `http://localhost:5173` in Chrome to access the **AegisKey Dashboard**.

---

### Step 5 — Load the Chrome MV3 Extension (`browser-extension/`)

1. Open Google Chrome and navigate to `chrome://extensions`.
2. Toggle **Developer mode** ON (top-right corner).
3. Click **Load unpacked** and select the `browser-extension/` folder from this repository.
4. Pin **AegisKey — Passkey Provider & Website Vault** to the Chrome toolbar.
5. Click the AegisKey extension icon and sign in with either:
   - The seeded demo account: `student@crypto.edu` / `CryptoPass#2026`, **or**
   - A new account registered via the Dashboard (`http://localhost:5173`).
6. Create a **Master Password** (≥ 10 characters) to initialize your client-side encrypted vault.

---

### Step 6 (Optional) — Start the Local Phishing-Resistance Lab (`http://127.0.0.1:8082`)

To test password phishing vs. WebAuthn passkey origin binding locally:

```powershell
node phishing-lab/server.js
```

> The phishing lab binds strictly to `127.0.0.1:8082` and only targets `http://localhost:8081` for safe, local educational testing. See [docs/PHISHING_COMPARISON.md](docs/PHISHING_COMPARISON.md) for methodology and results.

---

## 4. Quick Demo Walkthrough

1. Unlock your vault in the **AegisKey Chrome Extension** popup.
2. Visit the **Demo Relying Party** at `http://localhost:8081`.
3. Register a new passkey — AegisKey intercepts `navigator.credentials.create()`, prompts for approval, generates an **ES256** key pair locally, encrypts the private key with **AES-256-GCM**, and syncs only ciphertext to `http://localhost:8080`.
4. Log out and sign back in with your passkey — AegisKey intercepts `navigator.credentials.get()`, verifies `rpId` and `origin`, signs the challenge, and increments `signCount`.
5. Open the **AegisKey Dashboard** at `http://localhost:5173` to inspect synced passkey metadata, vault status, and security activity logs.

---

## 5. Running Automated Tests

| Test Suite | Directory | Command |
| :--- | :--- | :--- |
| **Extension Crypto & Frontend UI (Vitest)** | `frontend/` | `npm test` |
| **Frontend Production Build (Vite)** | `frontend/` | `npm run build` |
| **Backend Unit & Integration (JUnit 5)** | `backend/` | `mvn test` |
| **Demo RP Cryptographic Verification (JUnit 5)** | `demo-rp/` | `mvn test` |
| **Live API & Cross-User Isolation Script** | `backend/` | `.\scripts\verify-phase5.ps1` |
| **Playwright End-to-End Suites (Chromium + Extension)** | `e2e/` | `npm install` then `node phase5.spec.js`, `node phase6.spec.js`, `node phase7.spec.js`, or `node phishing-comparison.spec.js` |

> **Note:** For Playwright E2E suites, make sure PostgreSQL (`5432`), Backend (`8080`), Demo RP (`8081`), and Frontend (`5173`) are running first (and `phishing-lab/server.js` on `8082` for `phishing-comparison.spec.js`).

---

## 6. Environment Variables Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DB_HOST` | `localhost` | PostgreSQL host |
| `DB_PORT` | `5432` | PostgreSQL port |
| `DB_NAME` | `fido2_auth_db` | PostgreSQL database name |
| `DB_USERNAME` | `postgres` | PostgreSQL username |
| `DB_PASSWORD` | *(local default)* | PostgreSQL password |
| `SERVER_PORT` | `8080` | AegisKey backend port |
| `WEBAUTHN_RP_ID` | `localhost` | WebAuthn Relying Party ID |
| `WEBAUTHN_ALLOWED_ORIGINS` | `http://localhost:5173,...` | Comma-separated allowed origins |
| `VITE_API_BASE_URL` | `http://localhost:8080/api` | Backend API base URL for Vite frontend |

---

## 7. Project Structure

```text
Passwordless-authentication-system/
├── backend/              # Spring Boot 3 API + PostgreSQL JPA + /api/vault/* (Port 8080)
├── demo-rp/              # Standalone Yubico WebAuthn Demo Relying Party (Port 8081)
├── frontend/             # React 18 + Vite Dashboard + Vitest crypto/UI tests (Port 5173)
├── browser-extension/    # Chrome MV3 Extension (WebAuthn interceptor, ES256, AES-256-GCM vault)
├── phishing-lab/         # Local educational phishing-resistance test lab (Port 8082)
├── database/             # PostgreSQL schema.sql & demo-rp-schema.sql
├── e2e/                  # Playwright + Chromium end-to-end & phishing comparison suites
├── testing/              # Postman collections and test assets
├── docs/                 # Architecture, demo script, phishing comparison, team testing guide & evidence
├── documentation/        # API, architecture, security, and testing docs
├── docker-compose.yml    # One-command PostgreSQL 16 container setup
├── start-db.ps1          # Windows PowerShell PostgreSQL setup helper
├── start-backend.ps1     # Windows PowerShell Backend launcher
├── start-frontend.ps1    # Windows PowerShell Frontend launcher
├── .env.example          # Environment variable template
└── PHASES_README.md      # Phase-by-phase workflow guide (Phases 1–7)
```

---

## 8. Further Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System design, cryptographic specs, and threat model
- [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) — Step-by-step live demo script
- [docs/PHISHING_COMPARISON.md](docs/PHISHING_COMPARISON.md) — 20-trial password vs. passkey phishing resistance experiment
- [docs/TEAM_TESTING_GUIDE.md](docs/TEAM_TESTING_GUIDE.md) — Team QA and testing instructions
- [PHASES_README.md](PHASES_README.md) — Development phases (Phases 1–7)
