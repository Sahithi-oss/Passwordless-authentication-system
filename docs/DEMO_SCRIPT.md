# AegisKey — 5-Minute Live Demo Script

**Total Duration:** ~5 minutes  
**Prerequisites:** PostgreSQL (`5432`), AegisKey Backend (`8080`), Demo Relying Party (`8081`), React Dashboard (`5173`) running, and `browser-extension/` loaded unpacked in Chrome.

---

### Step 1 — Dashboard Sign-In & Overview (0:00 – 0:45)
1. Open **`http://localhost:5173/login`**.
2. Register a fresh account (or sign in with `student@crypto.edu` / `CryptoPass#2026`).
3. Observe the **Overview** page.

**Expected Result:**
- Dashboard signs in using **email + password only** (no dashboard passkey prompt).
- **Overview** shows `00` stored vault passkeys (for a new account) and the **Vault Status** card honestly reports **`Vault not set up`**.

---

### Step 2 — Set Up Zero-Knowledge Encrypted Vault in Extension (0:45 – 1:30)
1. Click the **AegisKey** icon in the Chrome toolbar to open `popup.html`.
2. Sign in with the same email and password.
3. Enter a master password (≥ 10 characters, e.g. `DemoVault#2026!`) and confirm it; observe the live strength meter.
4. Click **Create Master Password**.

**Expected Result:**
- Extension derives a 256-bit AES-GCM key locally via **PBKDF2-SHA256 (600,000 iterations, random 16-byte salt)** and uploads only `vault_meta` (salt + encrypted key-check) to `PUT /api/vault/meta`.
- Popup shows **`Unlocked (AES-256-GCM)`** and **Last synced**.
- Refreshing the Dashboard Overview now shows **`Vault set up`**.

---

### Step 3 — Create Passkey via Website Vault & Register on Demo RP (1:30 – 2:30)
1. In the Dashboard, open **Website Vault** (`/websites`).
2. Click the **Demo Relying Party** preset chip (`http://localhost:8081`, domain `localhost`), enter account email `demo@demo.local`, and click **`+ Add Website`**.
3. Click **`Create Passkey`** on the Demo Relying Party card.
4. On the newly opened **`http://localhost:8081`** tab, enter `demo@demo.local` and click **Register Passkey**.
5. In the AegisKey approval popup, verify the origin (`http://localhost:8081`) and RP ID (`localhost`), then click **Approve**.

**Expected Result:**
- Clicking **Create Passkey** marks the Website Vault entry **`Registration Pending`** and displays the guided banner: *"Click the site's own Register passkey button, then approve in AegisKey."*
- AegisKey generates an **ES256 (P-256)** key pair, encrypts the private key + user handle with AES-256-GCM (fresh 12-byte IV), uploads ciphertext to `POST /api/vault/credentials`, and returns a valid WebAuthn attestation.
- Demo RP verifies the attestation with Yubico `webauthn-server-core` and signs in `demo@demo.local` (`signCount = 0`).

---

### Step 4 — Lock Vault, Re-Authenticate & Verify Sign Count + Dashboard Updates (2:30 – 3:30)
1. In the AegisKey popup, click **Lock Vault**.
2. On **`http://localhost:8081`**, click **Log out**, then click **Sign in with Passkey**.
3. In the approval popup, enter a **wrong** master password first, then enter the **correct** master password (`DemoVault#2026!`) and click **Approve**.
4. Return to the Dashboard (`http://localhost:5173`):
   - Check **Website Vault** (refresh if needed).
   - Check **My Passkeys** (`/passkeys`): click **Rename**, set nickname to `Demo Laptop Key`, click **Save Name**, and reload the page.

**Expected Result:**
- Wrong master password displays **`Incorrect master password.`** and keeps **Approve** disabled.
- Correct master password unlocks the vault, signs the assertion, and logs into Demo RP with **`signCount = 1`**.
- **Website Vault** shows **`Authentication Available`** (or **`Registered`**) with a populated **Last Used** timestamp.
- **My Passkeys** lists `demo@demo.local` (no private key shown), and the nickname `Demo Laptop Key` persists across refresh.

---

### Step 5 — Phishing Protection (`127.0.0.1` / Lookalike Host) (3:30 – 4:15)
1. Open **`http://127.0.0.1:8081`** (same Demo RP server, different origin host than `localhost`).
2. Click **Sign in with Passkey**.

**Expected Result:**
- AegisKey checks the browser-verified `sender.tab.url` (`http://127.0.0.1:8081`) against the requested `rpId` (`localhost`), **blocks** the ceremony (`RP ID mismatch for localhost`), refuses to sign, and logs **`Blocked Domain Mismatch`** in **Security Activity**.

---

### Step 6 — Dashboard Delete & Extension Sync + Security Activity Audit (4:15 – 5:00)
1. In the Dashboard **My Passkeys** page, click **Delete** → **Confirm Delete** on `Demo Laptop Key`.
2. Open the AegisKey extension popup and click **Refresh** / **Sync**.
3. On **`http://localhost:8081`**, log out and click **Sign in with Passkey**.
4. Open **Security Activity** (`/security-activity`) in the Dashboard.

**Expected Result:**
- Passkey is removed from the Dashboard and PostgreSQL (`vault_credentials`).
- Extension drops the deleted passkey on sync (`0` passkeys) and Demo RP login no longer offers it.
- **Security Activity** shows readable events with timestamps: **`Passkey Created`**, **`Passkey Used`**, **`Vault Unlocked`**, **`Blocked Domain Mismatch`**, and **`Passkey Deleted`**.
