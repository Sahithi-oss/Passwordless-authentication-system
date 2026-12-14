# AegisKey — Simple Testing Guide for Teammates

This guide walks you through testing the whole **AegisKey** project step by step in plain English.

---

## 1. Before You Start (Turn Everything On)

Make sure these 4 things are running on your computer:

1. **PostgreSQL Database** (running on port `5432`, database name `fido2_auth_db`).
2. **AegisKey Backend** (port `8080`):
   ```powershell
   cd backend
   mvn spring-boot:run
   ```
3. **AegisKey Dashboard Frontend** (port `5173`):
   ```powershell
   cd frontend
   npm run dev
   ```
4. **Demo Website** (port `8081`):
   ```powershell
   cd demo-rp
   mvn spring-boot:run
   ```
5. **Load the AegisKey Chrome Extension**:
   - Open Chrome and go to `chrome://extensions`
   - Turn on **Developer mode** (top right)
   - Click **Load unpacked** and select the `browser-extension` folder
   - Pin **AegisKey** to your Chrome toolbar so it is easy to click
   - *(Tip: If you pull new code later, click the **Reload ↻** icon on AegisKey in `chrome://extensions`.)*

---

## 2. Step-by-Step Workflow Test

### Step 1: Create an Account on the AegisKey Dashboard
1. Open `http://localhost:5173`.
2. Sign up with an email and password (or sign in if you already have an account).
3. You should land on the **AegisKey Dashboard**.

### Step 2: Sign In to the AegisKey Extension & Set Up Your Vault
1. Click the **AegisKey** icon in the Chrome toolbar.
2. Sign in with the **same email and password** you used on the dashboard.
3. If this is your first time, create a **Master Password** (at least 10 characters) to lock/unlock your passkey vault.
4. Check that the extension shows **Status: Unlocked**.

### Step 3: Add the Demo Website to Your Website Vault
1. On the dashboard (`http://localhost:5173`), open the **Website Vault** tab.
2. Click the **Demo Relying Party** quick-fill button (or enter `http://localhost:8081`, domain `localhost`, and an account email).
3. Click **Save Website**.
4. You should see the **Demo Relying Party** card appear in your Website Vault list.

### Step 4: Register a Passkey on the Demo Website
1. Open `http://localhost:8081`.
2. Under **Register with Passkey**, enter a username/email (for example `alice@demo.local`) and a display name.
3. Click **Register with Passkey**.
4. The **AegisKey Approval Popup** will open automatically:
   - Check that it says **"AegisKey has recognized this website"**.
   - Click **Approve**.
5. **What should happen:**
   - The Demo Website shows a green banner at the top saying **Logged in as alice@demo.local (PASSKEY)**.
   - Your passkey appears in the **Registered Passkeys** table at the bottom.

### Step 5: Sign In with Your Passkey (Approve)
1. Click **Logout** on the Demo Website (`http://localhost:8081`).
2. Under **Sign In with Passkey**, click **Sign in with Passkey**.
3. The **AegisKey Approval Popup** should open right away (within 1–2 seconds).
4. Click **Approve**.
5. **What should happen:**
   - You are logged back in to the Demo Website.
   - **Sign-in count** increases by 1.
   - Go back to the Dashboard (`http://localhost:5173/websites`) and refresh: the **Demo Relying Party** card shows **Authentication Available** and an updated **Last Used Date**.

### Step 6: Test Clicking Cancel (or Closing the Popup)
1. Click **Logout** on the Demo Website.
2. Click **Sign in with Passkey** again.
3. When the AegisKey popup opens, click **Cancel** (or close the popup window with the **X** button).
4. **What should happen:**
   - The popup closes.
   - A red message appears right inside the **Sign In with Passkey** box:
     `Passkey authentication cancelled by user.`
   - You stay **logged out**.
   - The **Sign-in count** does **not** increase.

### Step 7: Test Locked Vault & Automatic Website Recognition
1. Click the **AegisKey** toolbar icon and click **Lock Vault**.
2. Open `http://localhost:8081` in a tab (or reload it).
3. If the small **Recognized Website** popup appears:
   - Try typing a wrong master password → it shows `Incorrect master password.`
   - Type the correct master password → it unlocks and tells you to click **Sign in with passkey** on the page.
4. Or, if you click **Sign in with Passkey** while the vault is locked:
   - The Approval Popup asks for your Master Password first.
   - **Approve** stays disabled until you unlock with the right Master Password.

### Step 8: Test Password Sign-In & 5-Attempt Lockout (Baseline)
1. On `http://localhost:8081`, under **Register with Password**, create a password for a test email (for example `bob@demo.local`).
2. Click **Logout**.
3. Under **Sign In with Password**:
   - **Correct password:** Shows a green success message (`Signed in successfully as bob@demo.local.`) and logs you in. Click **Logout**.
   - **Wrong password (attempts 1–4):** Shows a red error message right inside the card (`Invalid email or password`).
   - **5th wrong password in a row:** Shows a red lockout message (`Too many failed password attempts. Account temporarily locked.`).
   - **Correct password while locked:** Still blocked with the lockout message until the lockout timer expires.

### Step 9: Test Phishing Protection (Fake Lookalike Website)
1. Start the simulated fake website in a terminal:
   ```powershell
   node phishing-lab/server.js
   ```
2. Open Chrome with a fake domain pointing to localhost (for the demo):
   ```powershell
   chrome.exe --host-resolver-rules="MAP localhost.evil.test 127.0.0.1" http://localhost.evil.test:8082
   ```
3. **Test Password on the Fake Site:**
   - Type `bob@demo.local` and the real password into the fake form and click **Sign in with Password**.
   - **What happens:** The fake site captures the username & password and replays them to `http://localhost:8081` — **login succeeds** (showing why passwords can be phished).
4. **Test Passkey on the Fake Site:**
   - Click **Test 1**, **Test 2**, and **Test 3** under **Passkey Phishing Tests**.
   - **What happens:** All 3 attacks are **blocked**. AegisKey refuses to send your real passkey to the fake site.

### Step 10: Test Normal (Unmanaged) Websites
1. Visit any website you did **not** add to your AegisKey Website Vault (for example `https://login.microsoft.com` or `https://github.com`).
2. **What should happen:**
   - AegisKey does **not** pop up or inject anything onto the page.
   - If the site uses passkeys, Chrome handles it normally on its own.

---

## 3. Running Automated Tests (Optional)

If you want to verify everything automatically from the terminal (with PostgreSQL, Backend, Demo Website, and Frontend running):

```powershell
# 1. Frontend unit tests & build
cd frontend
npm test -- --run
npm run build

# 2. Backend & Demo Website tests
cd ..\backend
mvn test -o
cd ..\demo-rp
mvn test -o

# 3. End-to-end browser tests
cd ..\e2e
node phase7.spec.js
node ui-recognition.spec.js
node interception-scope.spec.js
node recognition-dialog.spec.js
```

---

## 4. Quick Troubleshooting

- **Extension changes aren't showing up:** Go to `chrome://extensions` and click **Reload ↻** on AegisKey, then refresh your webpage.
- **Demo Website changes aren't showing up:** Stop `demo-rp` (`Ctrl+C`), restart with `mvn spring-boot:run`, and hard-refresh the page (`Ctrl+Shift+R`).
- **Popup says you are signed out:** Click the AegisKey toolbar icon and sign in again with your dashboard account.

---

## 5. How to Demo This to Your Professor (5–7 Minute Script)

Keep these 3 tabs open before your professor arrives:
- **Tab 1:** AegisKey Dashboard (`http://localhost:5173/websites`) — signed in, with **Demo Relying Party** saved.
- **Tab 2:** Demo Website (`http://localhost:8081`) — logged out, ready to demo.
- **Tab 3:** Simulated Fake Website (`http://localhost.evil.test:8082` opened via `chrome.exe --host-resolver-rules="MAP localhost.evil.test 127.0.0.1" http://localhost.evil.test:8082`).

### Demo Flow (6 Short Scenes)

1. **Show the AegisKey Dashboard & Extension (30 sec)**
   - Show the **Website Vault** on `http://localhost:5173/websites` and click the **AegisKey** extension icon.
   - *What to say:* "AegisKey is our passkey manager. It only activates on websites the user adds to their vault, and private keys stay encrypted with the user's master password so the server never sees them."

2. **Live Passkey Registration & Sign-In (1 min)**
   - On `http://localhost:8081`, register a new passkey (`alice@demo.local`) → AegisKey popup opens → click **Approve** → logged in.
   - Click **Logout**, then click **Sign in with Passkey** → AegisKey popup opens right away → click **Approve** → logged in and **Sign-in count** goes up to `1`.
   - Switch to the Dashboard (`http://localhost:5173/websites`) and refresh → show **Authentication Available** and the updated **Last Used Date**.

3. **Show User Control: Cancel / Deny & Locked Vault (1 min)**
   - Click **Logout**, then **Sign in with Passkey** → click **Cancel** in the popup.
   - Point out the red message on the Demo Website: `Passkey authentication cancelled by user.`, user stays logged out, and sign-in count does **not** change.
   - Lock the vault in the extension popup, click **Sign in with Passkey** again, type a wrong master password (blocked with `Incorrect master password.` and **Approve** stays disabled), then unlock with the real master password.

4. **Show Password Baseline & Lockout (1 min)**
   - On `http://localhost:8081`, sign in with a registered password account (`bob@demo.local`):
     - Enter a wrong password → shows `Invalid email or password`.
     - Enter 5 wrong passwords in a row → account locks (`Too many failed password attempts. Account temporarily locked.`).

5. **The Highlight: Phishing Resistance Comparison (2 min)**
   - Switch to the **Simulated Fake Website** (`http://localhost.evil.test:8082`).
   - **Password attack:** Enter `bob@demo.local` + real password into the fake form → the attacker captures the password and replays it to `http://localhost:8081` → **LOGIN SUCCEEDS**.
   - **Passkey attacks:** Click **Test 1**, **Test 2**, and **Test 3** → **all 3 are blocked**.
   - *What to say:* "Passwords are just text, so a fake lookalike website can steal and replay them. Passkeys are cryptographically bound to the real website's domain, so AegisKey and the browser refuse to sign on any fake domain."

6. **Show Your Automated Results & Proof (30 sec)**
   - Open `docs/PHISHING_COMPARISON.md` (120-trial experiment table comparing password vs passkey across 6 attack types: lookalike phishing, relay, credential reuse, database dump, replay, and brute-force guessing).
   - Mention that all automated backend, frontend, and end-to-end browser tests pass (`docs/test-evidence/` screenshots).

