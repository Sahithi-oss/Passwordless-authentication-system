import { extensionApi, DEFAULT_WEB_APP_URL } from './api.js';
import {
  checkExtensionAuth,
  loginExtensionUser,
  logoutExtensionUser,
} from './auth.js';
import {
  normalizeHostname,
  findMatchingWebsites,
  isValidExternalUrl,
} from './matcher.js';
import {
  validateRpIdForOrigin,
  performRegistrationCeremony,
  performAssertionCeremony,
} from './authenticator.js';
import { decideWebAuthnInterception } from './interception-policy.js';
import { decideRecognitionDialog } from './recognition-policy.js';
import {
  DEFAULT_AUTO_LOCK_MINUTES,
  createVaultMeta,
  verifyAndDeriveVaultKey,
  exportSessionKeyJwk,
  importSessionKeyJwk,
  encryptCredentialRecord,
  decryptCredentialRecord,
} from './vault-crypto.js';

let cachedWebsites = [];
let cachedUser = null;
let lastSyncTime = 0;

const CACHE_TTL_MS = 15000;
const LEGACY_TEMP_CRED_KEY = 'aegis_temp_credentials_v1';
const VAULT_META_KEY = 'aegis_vault_meta_v1';
const ENCRYPTED_VAULT_KEY = 'aegis_encrypted_vault_v1';
const SYNC_QUEUE_KEY = 'aegis_sync_queue_v1';
const LAST_SYNCED_KEY = 'aegis_vault_last_synced_v1';
const WEBSITE_VAULT_CACHE_KEY = 'aegis_website_vault_cache_v1';
const RECOGNITION_COOLDOWN_KEY = 'aegis_recognition_cooldown_v1';
const RECOGNITION_SUPPRESSED_KEY = 'aegis_recognition_suppressed_v1';
const RECOGNITION_ENABLED_KEY = 'aegis_recognition_enabled_v1';
const SESSION_KEY_STORAGE = 'aegis_session_vault_key_v1';
const AUTO_LOCK_ALARM = 'aegis_vault_auto_lock';
const DASHBOARD_ORIGINS = new Set([
  'http://localhost:5173',
  'http://127.0.0.1:5173',
]);

// Map<requestId, { sendResponse, request, windowId }>
const pendingApprovals = new Map();

// Active automatic recognition dialog (at most one open at a time)
let activeRecognitionDialog = null;
let recognitionOpening = false;

async function getVaultMeta() {
  const res = await chrome.storage.local.get([VAULT_META_KEY]);
  return res[VAULT_META_KEY] || null;
}

async function loadEncryptedCredentials() {
  const res = await chrome.storage.local.get([ENCRYPTED_VAULT_KEY]);
  return Array.isArray(res[ENCRYPTED_VAULT_KEY]) ? res[ENCRYPTED_VAULT_KEY] : [];
}

async function saveEncryptedCredentials(list) {
  await chrome.storage.local.set({ [ENCRYPTED_VAULT_KEY]: list });
}

async function lockVaultSession() {
  await chrome.storage.session.remove([SESSION_KEY_STORAGE]);
  if (chrome.alarms) {
    chrome.alarms.clear(AUTO_LOCK_ALARM);
  }
}

async function storeUnlockedVaultKey(vaultKey, autoLockMinutes = DEFAULT_AUTO_LOCK_MINUTES) {
  const minutes = Math.max(1, Math.min(60, Number(autoLockMinutes) || DEFAULT_AUTO_LOCK_MINUTES));
  const jwk = await exportSessionKeyJwk(vaultKey);
  const expiresAt = Date.now() + minutes * 60 * 1000;
  await chrome.storage.session.set({
    [SESSION_KEY_STORAGE]: {
      jwk,
      expiresAt,
      autoLockMinutes: minutes,
    },
  });
  if (chrome.alarms) {
    chrome.alarms.create(AUTO_LOCK_ALARM, { delayInMinutes: minutes });
  }
}

async function getUnlockedVaultKey() {
  const res = await chrome.storage.session.get([SESSION_KEY_STORAGE]);
  const sessionEntry = res[SESSION_KEY_STORAGE];
  if (!sessionEntry || !sessionEntry.jwk || !sessionEntry.expiresAt) {
    return null;
  }
  if (Date.now() >= sessionEntry.expiresAt) {
    await lockVaultSession();
    return null;
  }
  try {
    return await importSessionKeyJwk(sessionEntry.jwk);
  } catch {
    await lockVaultSession();
    return null;
  }
}

/**
 * Migrates any Phase 3 plaintext credentials from aegis_temp_credentials_v1
 * into AES-256-GCM encrypted records, then deletes the plaintext copy immediately.
 */
async function migratePlaintextCredentialsIfPresent(vaultKey) {
  const legacyRes = await chrome.storage.local.get([LEGACY_TEMP_CRED_KEY]);
  const legacyList = Array.isArray(legacyRes[LEGACY_TEMP_CRED_KEY])
    ? legacyRes[LEGACY_TEMP_CRED_KEY]
    : [];
  if (legacyList.length === 0) {
    return 0;
  }

  const existingEncrypted = await loadEncryptedCredentials();
  const existingIds = new Set(existingEncrypted.map((c) => c.credentialId));
  let migratedCount = 0;

  for (const plain of legacyList) {
    if (!plain || !plain.credentialId || existingIds.has(plain.credentialId)) {
      continue;
    }
    const encrypted = await encryptCredentialRecord(vaultKey, plain);
    existingEncrypted.push(encrypted);
    existingIds.add(plain.credentialId);
    migratedCount += 1;
  }

  await saveEncryptedCredentials(existingEncrypted);
  await chrome.storage.local.remove([LEGACY_TEMP_CRED_KEY]);
  return migratedCount;
}

async function loadSyncQueue() {
  const res = await chrome.storage.local.get([SYNC_QUEUE_KEY]);
  return Array.isArray(res[SYNC_QUEUE_KEY]) ? res[SYNC_QUEUE_KEY] : [];
}

async function enqueueSyncOp(op) {
  const queue = await loadSyncQueue();
  queue.push({ ...op, queuedAt: new Date().toISOString() });
  await chrome.storage.local.set({ [SYNC_QUEUE_KEY]: queue });
}

async function flushOfflineSyncQueue() {
  const queue = await loadSyncQueue();
  if (queue.length === 0) return;

  const remaining = [];
  for (const op of queue) {
    try {
      if (op.kind === 'PUT_META') {
        await extensionApi.putVaultMeta(op.payload);
      } else if (op.kind === 'CREATE_CRED') {
        const created = await extensionApi.createVaultCredential(op.payload);
        if (created && created.id) {
          const creds = await loadEncryptedCredentials();
          const idx = creds.findIndex((c) => c.credentialId === op.payload.credentialId);
          if (idx >= 0) {
            creds[idx].serverId = created.id;
            creds[idx].updatedAt = created.updatedAt || new Date().toISOString();
            await saveEncryptedCredentials(creds);
          }
        }
      } else if (op.kind === 'UPDATE_CRED' && op.serverId) {
        await extensionApi.updateVaultCredential(op.serverId, op.payload);
      } else if (op.kind === 'DELETE_CRED' && op.serverId) {
        await extensionApi.deleteVaultCredential(op.serverId);
      }
    } catch (err) {
      // Drop 409 Conflict / 404 Not Found; keep transient/offline errors for retry
      if (err && (err.status === 409 || err.status === 404)) {
        continue;
      }
      remaining.push(op);
    }
  }
  await chrome.storage.local.set({ [SYNC_QUEUE_KEY]: remaining });
}

/**
 * Synchronizes zero-knowledge vault metadata and ciphertext credentials with the AegisKey server.
 * - First device uploads salt + keyCheck; later devices download them to unlock with the same master password.
 * - Last-write-wins merge by updatedAt; credentials deleted on the server are dropped locally.
 */
async function syncEncryptedVaultWithServer() {
  const authState = await checkExtensionAuth();
  if (!authState.authenticated) {
    return false;
  }

  try {
    await flushOfflineSyncQueue();

    // 1. Sync vault_meta (kdfSalt, kdfIterations, keyCheckBlob, keyCheckIv)
    const [localMeta, serverMeta] = await Promise.all([
      getVaultMeta(),
      extensionApi.getVaultMeta(),
    ]);

    if (serverMeta && serverMeta.initialized && !localMeta) {
      await chrome.storage.local.set({
        [VAULT_META_KEY]: {
          kdfSalt: serverMeta.kdfSalt,
          kdfIterations: serverMeta.kdfIterations,
          keyCheckBlob: serverMeta.keyCheckBlob,
          keyCheckIv: serverMeta.keyCheckIv,
          autoLockMinutes: DEFAULT_AUTO_LOCK_MINUTES,
          createdAt: serverMeta.createdAt || new Date().toISOString(),
        },
      });
    } else if (localMeta && (!serverMeta || !serverMeta.initialized)) {
      await extensionApi.putVaultMeta({
        kdfSalt: localMeta.kdfSalt,
        kdfIterations: localMeta.kdfIterations,
        keyCheckBlob: localMeta.keyCheckBlob,
        keyCheckIv: localMeta.keyCheckIv,
      });
    }

    // 2. Sync vault_credentials (last-write-wins; drop server-deleted credentials)
    const [localCreds, serverCreds] = await Promise.all([
      loadEncryptedCredentials(),
      extensionApi.listVaultCredentials(),
    ]);

    const serverByCredId = new Map(
      (Array.isArray(serverCreds) ? serverCreds : []).map((sc) => [sc.credentialId, sc])
    );
    const localByCredId = new Map(localCreds.map((lc) => [lc.credentialId, lc]));
    const merged = [];

    // Process all credentials currently on server
    for (const [credId, sc] of serverByCredId.entries()) {
      const lc = localByCredId.get(credId);
      if (!lc) {
        merged.push({
          serverId: sc.id,
          credentialId: sc.credentialId,
          rpId: sc.rpId,
          origin: sc.rpId === 'localhost' ? 'http://localhost:8081' : `https://${sc.rpId}`,
          displayName: sc.displayName,
          userName: sc.displayName,
          nickname: sc.nickname || null,
          encryptedBlob: sc.encryptedBlob,
          iv: sc.iv,
          signCount: Number(sc.signCount) || 0,
          deviceLabel: sc.deviceLabel || null,
          createdAt: sc.createdAt,
          updatedAt: sc.updatedAt || sc.createdAt,
          lastUsedAt: sc.lastUsedAt || null,
        });
      } else {
        const localUpdated = Date.parse(lc.updatedAt || lc.createdAt || 0) || 0;
        const serverUpdated = Date.parse(sc.updatedAt || sc.createdAt || 0) || 0;
        if (serverUpdated >= localUpdated) {
          merged.push({
            ...lc,
            serverId: sc.id,
            displayName: sc.displayName,
            nickname: sc.nickname || null,
            encryptedBlob: sc.encryptedBlob,
            iv: sc.iv,
            signCount: Math.max(Number(sc.signCount) || 0, Number(lc.signCount) || 0),
            updatedAt: sc.updatedAt || lc.updatedAt,
            lastUsedAt: sc.lastUsedAt || lc.lastUsedAt,
          });
        } else {
          // Local edit is newer -> push update to server
          await extensionApi.updateVaultCredential(sc.id, {
            nickname: lc.nickname || null,
            signCount: Number(lc.signCount) || 0,
            lastUsedAt: lc.lastUsedAt || null,
            encryptedBlob: lc.encryptedBlob,
            iv: lc.iv,
            deviceLabel: lc.deviceLabel || 'Chrome Extension',
          });
          merged.push({ ...lc, serverId: sc.id });
        }
      }
    }

    // Upload local-only credentials (never synced before); drop ones that HAD serverId (deleted on server)
    for (const [credId, lc] of localByCredId.entries()) {
      if (serverByCredId.has(credId)) continue;
      if (lc.serverId) {
        // Previously synced and deleted on server -> drop locally
        continue;
      }
      const created = await extensionApi.createVaultCredential({
        rpId: lc.rpId,
        credentialId: lc.credentialId,
        displayName: lc.displayName || lc.userName || 'Saved Passkey',
        nickname: lc.nickname || null,
        encryptedBlob: lc.encryptedBlob,
        iv: lc.iv,
        signCount: Number(lc.signCount) || 0,
        deviceLabel: lc.deviceLabel || 'Chrome Extension',
      });
      merged.push({
        ...lc,
        serverId: created.id,
        updatedAt: created.updatedAt || new Date().toISOString(),
      });
    }

    await saveEncryptedCredentials(merged);
    await chrome.storage.local.set({ [LAST_SYNCED_KEY]: new Date().toISOString() });
    // Keep Website Vault offline cache refreshed alongside vault sync data
    try {
      await syncVaultFromBackend(true);
    } catch {
      // Keep existing local cache if websites endpoint fails transiently
    }
    return true;
  } catch {
    return false;
  }
}

async function getVaultStatusSummary() {
  const [meta, encryptedCreds, unlockedKey, queue, syncRes] = await Promise.all([
    getVaultMeta(),
    loadEncryptedCredentials(),
    getUnlockedVaultKey(),
    loadSyncQueue(),
    chrome.storage.local.get([LAST_SYNCED_KEY]),
  ]);
  return {
    initialized: Boolean(meta),
    unlocked: Boolean(unlockedKey),
    autoLockMinutes: meta?.autoLockMinutes || DEFAULT_AUTO_LOCK_MINUTES,
    credentialCount: encryptedCreds.length,
    kdfIterations: meta?.kdfIterations || null,
    lastSyncedAt: syncRes[LAST_SYNCED_KEY] || null,
    pendingSyncCount: queue.length,
    credentials: encryptedCreds.map((c) => ({
      credentialId: c.credentialId,
      serverId: c.serverId || null,
      rpId: c.rpId,
      displayName: c.displayName || c.userName || 'Saved Passkey',
      nickname: c.nickname || null,
      signCount: Number(c.signCount) || 0,
      lastUsedAt: c.lastUsedAt || null,
    })),
  };
}

if (chrome.alarms) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === AUTO_LOCK_ALARM) {
      lockVaultSession();
    }
  });
}

function closeActiveRecognitionDialog() {
  if (!activeRecognitionDialog) return;
  const winId = activeRecognitionDialog.windowId;
  activeRecognitionDialog = null;
  if (winId) {
    try {
      chrome.windows.remove(winId, () => {
        void chrome.runtime.lastError;
      });
    } catch {
      // Ignore if window already closed
    }
  }
}

async function getRecognitionPrefs() {
  const res = await chrome.storage.local.get([
    RECOGNITION_COOLDOWN_KEY,
    RECOGNITION_SUPPRESSED_KEY,
    RECOGNITION_ENABLED_KEY,
  ]);
  return {
    cooldownByDomain:
      res[RECOGNITION_COOLDOWN_KEY] && typeof res[RECOGNITION_COOLDOWN_KEY] === 'object'
        ? res[RECOGNITION_COOLDOWN_KEY]
        : {},
    suppressedDomains:
      res[RECOGNITION_SUPPRESSED_KEY] && typeof res[RECOGNITION_SUPPRESSED_KEY] === 'object'
        ? res[RECOGNITION_SUPPRESSED_KEY]
        : {},
    globalEnabled:
      typeof res[RECOGNITION_ENABLED_KEY] === 'boolean' ? res[RECOGNITION_ENABLED_KEY] : true,
  };
}

function safeGetTab(tabId) {
  return new Promise((resolve) => {
    try {
      chrome.tabs.get(tabId, (tab) => {
        if (chrome.runtime.lastError || !tab) {
          resolve(null);
          return;
        }
        resolve(tab);
      });
    } catch {
      resolve(null);
    }
  });
}

function safeGetWindow(windowId) {
  return new Promise((resolve) => {
    try {
      chrome.windows.get(windowId, (win) => {
        if (chrome.runtime.lastError || !win) {
          resolve(null);
          return;
        }
        resolve(win);
      });
    } catch {
      resolve(null);
    }
  });
}

if (chrome.tabs && chrome.tabs.onUpdated) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
    if (!changeInfo || changeInfo.status !== 'complete') {
      return;
    }

    (async () => {
      try {
        if (activeRecognitionDialog || recognitionOpening || pendingApprovals.size > 0) {
          return;
        }

        const freshTab = await safeGetTab(tabId);
        if (!freshTab || !freshTab.url || !freshTab.active) {
          return;
        }

        const parentWin = await safeGetWindow(freshTab.windowId);
        if (!parentWin || !parentWin.focused) {
          return;
        }

        const [prefs, storedCredentials, websiteState] = await Promise.all([
          getRecognitionPrefs(),
          loadEncryptedCredentials(),
          loadWebsiteVaultForInterception('', 'get'),
        ]);

        if (!websiteState.loaded || websiteState.websites.length === 0) {
          return;
        }

        const decision = decideRecognitionDialog({
          tabUrl: freshTab.url,
          status: 'complete',
          isTopLevel: true,
          isActiveTab: Boolean(freshTab.active),
          isWindowFocused: Boolean(parentWin.focused),
          globalEnabled: prefs.globalEnabled,
          hasOpenDialog: Boolean(
            activeRecognitionDialog || recognitionOpening || pendingApprovals.size > 0
          ),
          nowMs: Date.now(),
          cooldownByDomain: prefs.cooldownByDomain,
          suppressedDomains: prefs.suppressedDomains,
          websiteVaultEntries: websiteState.websites,
          storedCredentials,
          dashboardOrigins: DASHBOARD_ORIGINS,
        });

        if (!decision.show) {
          return;
        }

        recognitionOpening = true;
        try {
          // Record 10-minute cooldown immediately (stores domain + timestamp only)
          const updatedCooldown = {
            ...prefs.cooldownByDomain,
            [decision.domainKey]: Date.now(),
          };
          await chrome.storage.local.set({ [RECOGNITION_COOLDOWN_KEY]: updatedCooldown });

          const popupWidth = 420;
          const popupHeight = 520;
          const left = Math.max(
            0,
            Math.round((parentWin.left || 0) + (parentWin.width || 1280) - popupWidth - 20)
          );
          const top = Math.max(0, Math.round((parentWin.top || 0) + 72));

          const info = {
            domainKey: decision.domainKey,
            hostname: decision.hostname,
            websiteName: decision.primaryWebsite.websiteName || decision.hostname,
            account: decision.primaryWebsite.email || decision.matchingCredentials[0]?.displayName || 'Saved account',
            credentialStatus:
              decision.primaryWebsite.credentialStatus || 'Authentication Available',
          };

          const recUrl = chrome.runtime.getURL('recognition.html');
          await new Promise((resolve) => {
            try {
              chrome.windows.create(
                {
                  url: recUrl,
                  type: 'popup',
                  width: popupWidth,
                  height: popupHeight,
                  left,
                  top,
                  focused: true,
                },
                (createdWin) => {
                  if (!chrome.runtime.lastError && createdWin && createdWin.id) {
                    activeRecognitionDialog = {
                      windowId: createdWin.id,
                      tabId,
                      info,
                    };
                  }
                  resolve();
                }
              );
            } catch {
              resolve();
            }
          });
        } finally {
          recognitionOpening = false;
        }
      } catch {
        recognitionOpening = false;
      }
    })();
  });
}

chrome.windows.onRemoved.addListener((closedWindowId) => {
  if (activeRecognitionDialog && activeRecognitionDialog.windowId === closedWindowId) {
    activeRecognitionDialog = null;
  }
  for (const [reqId, pending] of pendingApprovals.entries()) {
    if (pending.windowId === closedWindowId) {
      pendingApprovals.delete(reqId);
      pending.sendResponse({ action: 'CANCELLED' });
    }
  }
});

async function saveWebsiteVaultCache(websites) {
  await chrome.storage.local.set({
    [WEBSITE_VAULT_CACHE_KEY]: {
      websites: Array.isArray(websites) ? websites : [],
      cachedAt: Date.now(),
    },
  });
}

async function clearWebsiteVaultCache() {
  await chrome.storage.local.remove([WEBSITE_VAULT_CACHE_KEY]);
}

async function loadWebsiteVaultFromLocalCache() {
  const res = await chrome.storage.local.get([WEBSITE_VAULT_CACHE_KEY]);
  const entry = res[WEBSITE_VAULT_CACHE_KEY];
  if (entry && Array.isArray(entry.websites)) {
    return { loaded: true, websites: entry.websites };
  }
  return { loaded: false, websites: [] };
}

const INTERCEPTION_SYNC_TIMEOUT_MS = 2500;

/**
 * Resolves the Website Vault list for interception decisions WITHOUT stalling
 * the approval popup on slow/unreachable backend network calls:
 * - For `get()` (Sign in with passkey): interception is decided from local
 *   storedCredentials; use the in-memory or persistent chrome.storage.local cache
 *   immediately (< 5 ms) and refresh from the backend in the background if stale.
 * - For `create()`: if the in-memory or local cache already matches originHostname,
 *   return immediately (< 5 ms) and refresh in the background; otherwise perform a
 *   bounded quick sync (2.5 s timeout) so newly added dashboard sites work immediately.
 */
async function loadWebsiteVaultForInterception(originHostname = '', operation = 'get') {
  const now = Date.now();
  const inMemoryFresh = cachedUser && now - lastSyncTime < CACHE_TTL_MS;
  if (inMemoryFresh) {
    if (
      operation !== 'create' ||
      !originHostname ||
      findMatchingWebsites(originHostname, cachedWebsites).length > 0
    ) {
      return { loaded: true, websites: cachedWebsites };
    }
  }

  // Fast path: read persistent offline cache from chrome.storage.local (< 5 ms)
  const localCache = await loadWebsiteVaultFromLocalCache();
  if (localCache.loaded) {
    const cacheHasMatch =
      operation !== 'create' ||
      !originHostname ||
      findMatchingWebsites(originHostname, localCache.websites).length > 0;
    if (cacheHasMatch) {
      // Refresh in the background without blocking popup creation
      syncVaultFromBackend(false, { timeoutMs: INTERCEPTION_SYNC_TIMEOUT_MS }).catch(() => {});
      return localCache;
    }
  }

  // Only hit the network synchronously when we have no local match yet (capped at 2.5 s)
  try {
    const state = await syncVaultFromBackend(operation === 'create', {
      timeoutMs: INTERCEPTION_SYNC_TIMEOUT_MS,
    });
    if (state.authenticated) {
      return { loaded: true, websites: state.websites };
    }
    if (state.networkError && localCache.loaded) {
      return localCache;
    }
    return { loaded: false, websites: [] };
  } catch {
    return localCache;
  }
}

async function syncVaultFromBackend(force = false, requestOptions = {}) {
  const now = Date.now();
  if (!force && cachedUser && now - lastSyncTime < CACHE_TTL_MS) {
    return { authenticated: true, user: cachedUser, websites: cachedWebsites };
  }

  const authState = await checkExtensionAuth(requestOptions);
  if (!authState.authenticated) {
    if (authState.networkError) {
      // Preserve offline Website Vault cache when backend is unreachable or timed out
      return {
        authenticated: false,
        networkError: true,
        expired: false,
        user: null,
        websites: [],
      };
    }
    cachedUser = null;
    cachedWebsites = [];
    lastSyncTime = 0;
    await clearWebsiteVaultCache();
    return {
      authenticated: false,
      expired: Boolean(authState.expired),
      user: null,
      websites: [],
    };
  }

  try {
    const websites = await extensionApi.listWebsites(requestOptions);
    cachedUser = authState.user;
    cachedWebsites = Array.isArray(websites) ? websites : [];
    lastSyncTime = Date.now();
    await saveWebsiteVaultCache(cachedWebsites);
    return {
      authenticated: true,
      user: cachedUser,
      websites: cachedWebsites,
    };
  } catch (err) {
    if (err.status === 401) {
      cachedUser = null;
      cachedWebsites = [];
      await clearWebsiteVaultCache();
      return { authenticated: false, expired: true, user: null, websites: [] };
    }
    throw err;
  }
}

function updateExtensionBadge(tabId, matchCount) {
  if (!chrome?.action) return;
  if (matchCount > 0) {
    chrome.action.setBadgeText({ tabId, text: String(matchCount) });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#2563EB' });
  } else {
    chrome.action.setBadgeText({ tabId, text: '' });
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== 'string') {
    return false;
  }

  // 1. Content Script asks if current website is registered in AegisKey Website Vault
  if (message.type === 'AEGIS_CHECK_CURRENT_SITE') {
    (async () => {
      try {
        const senderUrl = sender?.tab?.url || message.url || '';
        let hostname = '';
        let protocol = '';
        if (senderUrl) {
          const parsed = new URL(senderUrl);
          hostname = normalizeHostname(parsed.hostname);
          protocol = parsed.protocol;
        } else {
          hostname = normalizeHostname(message.hostname);
          protocol = message.protocol || 'https:';
        }

        // Ignore AegisKey's own localhost dashboard or empty hostnames
        if (
          !hostname ||
          hostname === 'localhost' ||
          hostname === '127.0.0.1'
        ) {
          sendResponse({ matched: false, matches: [] });
          return;
        }

        const state = await syncVaultFromBackend(false);
        if (!state.authenticated) {
          if (sender?.tab?.id) updateExtensionBadge(sender.tab.id, 0);
          sendResponse({ matched: false, authenticated: false, matches: [] });
          return;
        }

        const matches = findMatchingWebsites(hostname, state.websites);
        if (sender?.tab?.id) {
          updateExtensionBadge(sender.tab.id, matches.length);
        }

        sendResponse({
          matched: matches.length > 0,
          authenticated: true,
          hostname,
          isHttps: protocol === 'https:',
          matches,
          dashboardUrl: `${DEFAULT_WEB_APP_URL}/websites`,
        });
      } catch (err) {
        sendResponse({
          matched: false,
          error: err.message || 'Could not check Website Vault.',
          matches: [],
        });
      }
    })();
    return true;
  }

  // 2. Content Script or Popup requests opening a validated URL in a new tab
  if (message.type === 'AEGIS_OPEN_URL') {
    const targetUrl = message.url;
    if (isValidExternalUrl(targetUrl)) {
      chrome.tabs.create({ url: targetUrl });
      sendResponse({ opened: true });
    } else {
      sendResponse({ opened: false, error: 'Blocked invalid or unsafe URL.' });
    }
    return false;
  }

  // 3. Popup requests full authentication + current tab matching state
  if (message.type === 'AEGIS_GET_POPUP_STATE') {
    (async () => {
      try {
        const forceRefresh = Boolean(message.forceRefresh);
        const [state, vaultStatus, recPrefs] = await Promise.all([
          syncVaultFromBackend(forceRefresh),
          getVaultStatusSummary(),
          getRecognitionPrefs(),
        ]);
        const hostname = normalizeHostname(message.hostname || '');
        const matches = state.authenticated
          ? findMatchingWebsites(hostname, state.websites)
          : [];

        sendResponse({
          ok: true,
          authenticated: state.authenticated,
          expired: Boolean(state.expired),
          user: state.user,
          websites: state.websites,
          matches,
          hostname,
          vaultStatus,
          recognitionDialogEnabled: recPrefs.globalEnabled,
          dashboardUrl: DEFAULT_WEB_APP_URL,
        });
      } catch (err) {
        sendResponse({
          ok: false,
          authenticated: false,
          error:
            err.message ||
            'Cannot reach AegisKey backend at http://localhost:8080.',
        });
      }
    })();
    return true;
  }

  // 4. Popup initiates Sign-In (pulls zero-knowledge vault meta & credentials immediately)
  if (message.type === 'AEGIS_EXTENSION_LOGIN') {
    (async () => {
      try {
        await loginExtensionUser(message.email, message.password);
        await syncEncryptedVaultWithServer();
        const [state, vaultStatus] = await Promise.all([
          syncVaultFromBackend(true),
          getVaultStatusSummary(),
        ]);
        const hostname = normalizeHostname(message.hostname || '');
        const matches = findMatchingWebsites(hostname, state.websites);
        sendResponse({
          ok: true,
          authenticated: true,
          user: state.user,
          websites: state.websites,
          matches,
          vaultStatus,
        });
      } catch (err) {
        sendResponse({
          ok: false,
          error: err.message || 'Sign in failed.',
        });
      }
    })();
    return true;
  }

  // 5. Popup initiates Sign-Out
  if (message.type === 'AEGIS_EXTENSION_LOGOUT') {
    (async () => {
      try {
        await logoutExtensionUser();
      } finally {
        cachedUser = null;
        cachedWebsites = [];
        lastSyncTime = 0;
        await clearWebsiteVaultCache();
        sendResponse({ ok: true, authenticated: false });
      }
    })();
    return true;
  }

  // 6. Popup updates passkey status for a matched Website Vault entry
  if (message.type === 'AEGIS_UPDATE_WEBSITE_STATUS') {
    (async () => {
      try {
        const updated = await extensionApi.updateWebsitePasskeyStatus(
          message.websiteId,
          message.passkeyStatus
        );
        const state = await syncVaultFromBackend(true);
        const hostname = normalizeHostname(message.hostname || '');
        const matches = findMatchingWebsites(hostname, state.websites);
        sendResponse({
          ok: true,
          updated,
          websites: state.websites,
          matches,
        });
      } catch (err) {
        sendResponse({
          ok: false,
          error: err.message || 'Failed to update passkey status.',
        });
      }
    })();
    return true;
  }

  // 7. Phase 3: Intercepted WebAuthn request from isolated content script
  if (message.type === 'AEGIS_WEBAUTHN_INTERCEPT') {
    (async () => {
      const senderUrl = sender?.tab?.url || '';
      const isTopFrame = sender?.frameId === 0;
      const operation = message.operation === 'create' ? 'create' : 'get';
      const pk = message.publicKey || {};
      const requestedRpId = operation === 'create' ? pk.rp?.id : pk.rpId;

      if (!isTopFrame || !senderUrl) {
        sendResponse({
          action: 'ERROR',
          errorName: 'SecurityError',
          message: 'AegisKey only handles top-level frames in secure contexts.',
        });
        return;
      }

      let originHostname = '';
      try {
        originHostname = normalizeHostname(new URL(senderUrl).hostname);
      } catch {
        originHostname = '';
      }

      const [allCreds, websiteState] = await Promise.all([
        loadEncryptedCredentials(),
        loadWebsiteVaultForInterception(originHostname, operation),
      ]);

      const rpCheck = validateRpIdForOrigin(senderUrl, requestedRpId);
      if (!rpCheck.valid || DASHBOARD_ORIGINS.has(rpCheck.origin)) {
        if (!rpCheck.valid) {
          // Only block & log domain-mismatch if the requested RP ID is managed by AegisKey.
          // Unmanaged sites must pass through silently to the browser's native implementation.
          const normalizedReqRpId = normalizeHostname(requestedRpId || '');
          const managesRequestedRp =
            Boolean(normalizedReqRpId) &&
            (allCreds.some((c) => normalizeHostname(c.rpId) === normalizedReqRpId) ||
              (websiteState.loaded &&
                findMatchingWebsites(normalizedReqRpId, websiteState.websites).length > 0));
          if (!managesRequestedRp) {
            sendResponse({ action: 'FALLBACK_NATIVE' });
            return;
          }
          extensionApi
            .recordVaultActivity(
              'DOMAIN_MISMATCH_BLOCKED',
              `Blocked WebAuthn ${operation} with mismatched RP ID "${requestedRpId || 'unknown'}"`
            )
            .catch(() => {});
        }
        sendResponse({
          action: 'ERROR',
          errorName: 'SecurityError',
          message: rpCheck.reason || 'Invalid origin or RP ID.',
        });
        return;
      }

      const verifiedRpId = rpCheck.rpId;
      const verifiedOrigin = rpCheck.origin;

      // Decide BEFORE opening any popup, using only non-secret metadata (works while vault is locked)
      const decision = decideWebAuthnInterception({
        operation,
        originHostname,
        verifiedRpId,
        allowCredentials: pk.allowCredentials,
        mediation: pk.mediation || 'optional',
        userActivated: pk.userActivated !== false,
        storedCredentials: allCreds,
        websiteVaultEntries: websiteState.loaded ? websiteState.websites : null,
        websitesLoaded: websiteState.loaded,
      });

      if (!decision.intercept) {
        // Silently pass through to the browser's native implementation without logging or sending anything
        sendResponse({ action: 'FALLBACK_NATIVE' });
        return;
      }

      const vaultStatus = await getVaultStatusSummary();
      const matchedVaultEntries = decision.matchedWebsites;

      let candidateCredentials = [];
      let preselectedCredentialId = null;
      let linkedPendingVaultId = null;
      let primaryVaultEntry = matchedVaultEntries[0] || null;

      if (operation === 'create') {
        // Check excludeCredentials immediately using plaintext credentialId metadata
        const excludeIds = new Set(
          (Array.isArray(pk.excludeCredentials) ? pk.excludeCredentials : []).map((c) => c.id)
        );
        if (
          excludeIds.size > 0 &&
          allCreds.some((c) => c.rpId === verifiedRpId && excludeIds.has(c.credentialId))
        ) {
          sendResponse({
            action: 'ERROR',
            errorName: 'InvalidStateError',
            message: 'A passkey for this account already exists in AegisKey.',
          });
          return;
        }

        const requestedAccount = (pk.user?.name || pk.user?.displayName || '')
          .trim()
          .toLowerCase();
        const pendingEntries = matchedVaultEntries.filter(
          (v) => v.credentialStatus === 'Registration Pending'
        );
        const exactPending = requestedAccount
          ? pendingEntries.find(
              (v) => (v.email || '').trim().toLowerCase() === requestedAccount
            )
          : null;
        const matchedAccountEntry = requestedAccount
          ? matchedVaultEntries.find(
              (v) => (v.email || '').trim().toLowerCase() === requestedAccount
            )
          : null;
        const chosenVaultEntry = exactPending || pendingEntries[0] || matchedAccountEntry;
        if (chosenVaultEntry) {
          linkedPendingVaultId = chosenVaultEntry.id;
          primaryVaultEntry = chosenVaultEntry;
        }
      } else {
        // Authentication (get): use pre-filtered matching credentials from policy decision
        const linkedEntryByCredId = new Map();
        matchedVaultEntries.forEach((v) => {
          if (
            (v.credentialStatus === 'Registered' ||
              v.credentialStatus === 'Authentication Available') &&
            v.credentialIdRef
          ) {
            linkedEntryByCredId.set(v.credentialIdRef, v);
          }
        });

        candidateCredentials = decision.matchingCredentials.map((c) => {
          const linkedEntry = linkedEntryByCredId.get(c.credentialId) || null;
          return {
            credentialId: c.credentialId,
            userName: c.userName || c.displayName,
            userDisplayName: c.displayName || c.userName,
            signCount: c.signCount || 0,
            linkedVault: Boolean(linkedEntry),
            linkedVaultAccount: linkedEntry ? linkedEntry.email || null : null,
          };
        });

        const preferred = candidateCredentials.find((c) => c.linkedVault);
        preselectedCredentialId = preferred
          ? preferred.credentialId
          : candidateCredentials[0]?.credentialId || null;

        if (preselectedCredentialId && linkedEntryByCredId.has(preselectedCredentialId)) {
          primaryVaultEntry = linkedEntryByCredId.get(preselectedCredentialId);
        }
      }

      const accountLabel =
        operation === 'create'
          ? pk.user?.name || pk.user?.displayName || 'New passkey account'
          : candidateCredentials[0]?.userName || 'Saved passkey';

      const recognizedSite = {
        websiteName: primaryVaultEntry?.websiteName || verifiedRpId,
        vaultAccount: primaryVaultEntry?.email || null,
        credentialStatus:
          primaryVaultEntry?.credentialStatus ||
          (operation === 'get' ? 'Authentication Available' : 'Not Registered'),
        hasVaultEntry: Boolean(primaryVaultEntry),
      };

      const requestRecord = {
        requestId: message.requestId,
        operation,
        origin: verifiedOrigin,
        rpId: verifiedRpId,
        recognizedSite,
        accountLabel,
        mediation: pk.mediation || 'optional',
        publicKey: pk,
        linkedPendingVaultId,
        candidateCredentials,
        preselectedCredentialId,
        vaultInitialized: vaultStatus.initialized,
        vaultUnlocked: vaultStatus.unlocked,
      };

      // If the automatic recognition dialog is still open, close it so only the approval dialog is shown
      closeActiveRecognitionDialog();

      const approvalUrl = chrome.runtime.getURL(
        `approval.html?requestId=${encodeURIComponent(message.requestId)}`
      );

      const pendingEntry = {
        sendResponse,
        request: requestRecord,
        windowId: null,
      };
      pendingApprovals.set(message.requestId, pendingEntry);

      chrome.windows.create(
        {
          url: approvalUrl,
          type: 'popup',
          width: 440,
          height: 620,
          focused: true,
        },
        (win) => {
          if (chrome.runtime.lastError || !win) {
            pendingApprovals.delete(message.requestId);
            sendResponse({ action: 'FALLBACK_NATIVE' });
            return;
          }
          pendingEntry.windowId = win.id;
        }
      );
    })();
    return true;
  }

  // 8. Approval popup fetches request details (with live vault lock state)
  if (message.type === 'AEGIS_GET_APPROVAL_REQUEST') {
    (async () => {
      const pending = pendingApprovals.get(message.requestId);
      if (!pending) {
        sendResponse({ ok: false });
        return;
      }
      const vaultStatus = await getVaultStatusSummary();
      pending.request.vaultInitialized = vaultStatus.initialized;
      pending.request.vaultUnlocked = vaultStatus.unlocked;
      sendResponse({ ok: true, request: pending.request });
    })();
    return true;
  }

  // 9. Phase 4: Approval popup returns user decision — requires unlocked AES-256-GCM vault key
  if (message.type === 'AEGIS_APPROVAL_DECISION') {
    (async () => {
      const pending = pendingApprovals.get(message.requestId);
      if (!pending) {
        sendResponse({ ok: true });
        return;
      }
      pendingApprovals.delete(message.requestId);
      const { request, sendResponse: replyToPage } = pending;

      if (message.decision === 'FALLBACK_NATIVE') {
        replyToPage({ action: 'FALLBACK_NATIVE' });
        sendResponse({ ok: true });
        return;
      }
      if (message.decision !== 'APPROVE') {
        replyToPage({ action: 'CANCELLED' });
        sendResponse({ ok: true });
        return;
      }

      try {
        const vaultKey = await getUnlockedVaultKey();
        if (!vaultKey) {
          replyToPage({
            action: 'ERROR',
            errorName: 'NotAllowedError',
            message: 'AegisKey vault is locked.',
          });
          sendResponse({ ok: true });
          return;
        }

        const allCreds = await loadEncryptedCredentials();

        if (request.operation === 'create') {
          const { credentialRecord, serializedCredential } =
            await performRegistrationCeremony({
              verifiedRpId: request.rpId,
              verifiedOrigin: request.origin,
              publicKeyOptions: request.publicKey,
              existingCredentials: allCreds,
            });

          credentialRecord.websiteVaultId = request.linkedPendingVaultId || null;
          const encryptedRecord = await encryptCredentialRecord(vaultKey, credentialRecord);
          encryptedRecord.updatedAt = new Date().toISOString();
          encryptedRecord.deviceLabel = 'Chrome Extension';

          // Upload ciphertext to backend immediately, or queue if offline
          const createPayload = {
            rpId: encryptedRecord.rpId,
            credentialId: encryptedRecord.credentialId,
            displayName: encryptedRecord.displayName,
            nickname: null,
            encryptedBlob: encryptedRecord.encryptedBlob,
            iv: encryptedRecord.iv,
            signCount: 0,
            deviceLabel: 'Chrome Extension',
          };
          try {
            const uploaded = await extensionApi.createVaultCredential(createPayload);
            if (uploaded && uploaded.id) {
              encryptedRecord.serverId = uploaded.id;
              encryptedRecord.updatedAt = uploaded.updatedAt || encryptedRecord.updatedAt;
              await chrome.storage.local.set({ [LAST_SYNCED_KEY]: new Date().toISOString() });
            }
          } catch {
            await enqueueSyncOp({ kind: 'CREATE_CRED', payload: createPayload });
          }

          allCreds.push(encryptedRecord);
          await saveEncryptedCredentials(allCreds);

          replyToPage({
            action: 'CREDENTIAL',
            rpId: request.rpId,
            websiteVaultId: encryptedRecord.websiteVaultId,
            credential: serializedCredential,
          });
        } else {
          const chosenId =
            message.selectedCredentialId || request.preselectedCredentialId;
          const credIndex = allCreds.findIndex(
            (c) => c.rpId === request.rpId && c.credentialId === chosenId
          );
          if (credIndex < 0) {
            replyToPage({
              action: 'ERROR',
              errorName: 'NotAllowedError',
              message: 'Selected passkey credential was not found.',
            });
            sendResponse({ ok: true });
            return;
          }

          // Decrypt private key & user handle in memory strictly for signing
          const decryptedCred = await decryptCredentialRecord(vaultKey, allCreds[credIndex]);
          const { nextSignCount, lastUsedAt, serializedAssertion } =
            await performAssertionCeremony({
              verifiedRpId: request.rpId,
              verifiedOrigin: request.origin,
              challengeBase64Url: request.publicKey.challenge,
              credentialRecord: decryptedCred,
            });

          // Persist incremented signature counter & lastUsedAt (ciphertext untouched)
          allCreds[credIndex] = {
            ...allCreds[credIndex],
            signCount: nextSignCount,
            lastUsedAt,
            updatedAt: lastUsedAt,
          };
          await saveEncryptedCredentials(allCreds);

          // Sync updated signCount + lastUsedAt to server (or queue if offline)
          if (allCreds[credIndex].serverId) {
            const updatePayload = {
              signCount: nextSignCount,
              lastUsedAt,
            };
            try {
              await extensionApi.updateVaultCredential(allCreds[credIndex].serverId, updatePayload);
              await chrome.storage.local.set({ [LAST_SYNCED_KEY]: new Date().toISOString() });
            } catch {
              await enqueueSyncOp({
                kind: 'UPDATE_CRED',
                serverId: allCreds[credIndex].serverId,
                payload: updatePayload,
              });
            }
          }

          // Best-effort update Last Used on AegisKey backend Website Vault
          try {
            const vaultState = await syncVaultFromBackend(false);
            if (vaultState.authenticated) {
              await extensionApi.recordCredentialEvent({
                eventType: 'AUTH_SUCCESS',
                websiteVaultId: allCreds[credIndex].websiteVaultId || null,
                origin: request.origin,
                rpId: request.rpId,
                credentialId: allCreds[credIndex].credentialId,
              });
              await syncVaultFromBackend(true);
            }
          } catch {
            // Do not block site login if dashboard backend is offline
          }

          replyToPage({
            action: 'CREDENTIAL',
            rpId: request.rpId,
            credential: serializedAssertion,
          });
        }
      } catch (err) {
        replyToPage({
          action: 'ERROR',
          errorName: err?.name || 'NotAllowedError',
          message: err?.message || 'Passkey operation failed.',
        });
      }
      sendResponse({ ok: true });
    })();
    return true;
  }

  // 12. Phase 4: Master Password Setup (creates salt + 600k PBKDF2 key + keyCheck + migrates Phase 3 creds)
  if (message.type === 'AEGIS_VAULT_SETUP') {
    (async () => {
      try {
        const existingMeta = await getVaultMeta();
        if (existingMeta) {
          sendResponse({ ok: false, error: 'Vault master password is already configured.' });
          return;
        }
        const autoLockMinutes = Number(message.autoLockMinutes) || DEFAULT_AUTO_LOCK_MINUTES;
        const { vaultKey, meta } = await createVaultMeta(message.masterPassword, {
          autoLockMinutes,
        });
        await chrome.storage.local.set({ [VAULT_META_KEY]: meta });
        await storeUnlockedVaultKey(vaultKey, meta.autoLockMinutes);
        const migratedCount = await migratePlaintextCredentialsIfPresent(vaultKey);
        const metaPayload = {
          kdfSalt: meta.kdfSalt,
          kdfIterations: meta.kdfIterations,
          keyCheckBlob: meta.keyCheckBlob,
          keyCheckIv: meta.keyCheckIv,
        };
        try {
          await extensionApi.putVaultMeta(metaPayload);
          await syncEncryptedVaultWithServer();
        } catch {
          await enqueueSyncOp({ kind: 'PUT_META', payload: metaPayload });
        }
        const vaultStatus = await getVaultStatusSummary();
        sendResponse({ ok: true, vaultStatus, migratedCount });
      } catch (err) {
        sendResponse({
          ok: false,
          error: err?.message || 'Could not initialize encrypted vault.',
        });
      }
    })();
    return true;
  }

  // 13. Phase 4: Master Password Unlock (verifies keyCheck, stores key in chrome.storage.session)
  if (message.type === 'AEGIS_VAULT_UNLOCK') {
    (async () => {
      try {
        const meta = await getVaultMeta();
        if (!meta) {
          sendResponse({ ok: false, error: 'Vault has not been set up yet.' });
          return;
        }
        const vaultKey = await verifyAndDeriveVaultKey(message.masterPassword, meta);
        if (!vaultKey) {
          sendResponse({ ok: false, error: 'Incorrect master password.' });
          return;
        }
        await storeUnlockedVaultKey(vaultKey, meta.autoLockMinutes);
        await migratePlaintextCredentialsIfPresent(vaultKey);
        extensionApi
          .recordVaultActivity('VAULT_UNLOCKED', 'Encrypted passkey vault unlocked in Chrome Extension')
          .catch(() => {});
        await syncEncryptedVaultWithServer();
        const vaultStatus = await getVaultStatusSummary();
        sendResponse({ ok: true, vaultStatus });
      } catch {
        sendResponse({ ok: false, error: 'Incorrect master password.' });
      }
    })();
    return true;
  }

  // 14. Phase 4: Manual Lock Vault (clears chrome.storage.session key & auto-lock alarm)
  if (message.type === 'AEGIS_VAULT_LOCK') {
    (async () => {
      await lockVaultSession();
      const vaultStatus = await getVaultStatusSummary();
      sendResponse({ ok: true, vaultStatus });
    })();
    return true;
  }

  // 15. Phase 4: Update configurable auto-lock timer
  if (message.type === 'AEGIS_VAULT_SET_AUTOLOCK') {
    (async () => {
      const meta = await getVaultMeta();
      if (!meta) {
        sendResponse({ ok: false, error: 'Vault not initialized.' });
        return;
      }
      const minutes = Math.max(1, Math.min(60, Number(message.autoLockMinutes) || DEFAULT_AUTO_LOCK_MINUTES));
      meta.autoLockMinutes = minutes;
      await chrome.storage.local.set({ [VAULT_META_KEY]: meta });

      const unlockedKey = await getUnlockedVaultKey();
      if (unlockedKey) {
        await storeUnlockedVaultKey(unlockedKey, minutes);
      }
      const vaultStatus = await getVaultStatusSummary();
      sendResponse({ ok: true, vaultStatus });
    })();
    return true;
  }

  // 16. Phase 5: Manual Sync Now from extension popup
  if (message.type === 'AEGIS_VAULT_SYNC_NOW') {
    (async () => {
      const synced = await syncEncryptedVaultWithServer();
      const vaultStatus = await getVaultStatusSummary();
      sendResponse({ ok: synced, vaultStatus });
    })();
    return true;
  }

  // 17. Phase 5: Delete a stored encrypted passkey from extension popup & sync deletion to server
  if (message.type === 'AEGIS_VAULT_DELETE_CREDENTIAL') {
    (async () => {
      const targetCredId = message.credentialId;
      const creds = await loadEncryptedCredentials();
      const target = creds.find((c) => c.credentialId === targetCredId);
      const remaining = creds.filter((c) => c.credentialId !== targetCredId);
      await saveEncryptedCredentials(remaining);

      if (target && target.serverId) {
        try {
          await extensionApi.deleteVaultCredential(target.serverId);
          await chrome.storage.local.set({ [LAST_SYNCED_KEY]: new Date().toISOString() });
        } catch {
          await enqueueSyncOp({ kind: 'DELETE_CRED', serverId: target.serverId });
        }
      }
      const vaultStatus = await getVaultStatusSummary();
      sendResponse({ ok: true, vaultStatus });
    })();
    return true;
  }

  // 18. Recognition dialog fetches current recognized site metadata + vault lock status
  if (message.type === 'AEGIS_GET_RECOGNITION_INFO') {
    (async () => {
      if (!activeRecognitionDialog || !activeRecognitionDialog.info) {
        sendResponse({ ok: false });
        return;
      }
      const vaultStatus = await getVaultStatusSummary();
      sendResponse({
        ok: true,
        info: activeRecognitionDialog.info,
        vaultStatus,
      });
    })();
    return true;
  }

  // 19. Per-site "Don't show again" checkbox from recognition dialog (stores domain only)
  if (message.type === 'AEGIS_RECOGNITION_SET_SUPPRESSED') {
    (async () => {
      const domain = normalizeHostname(message.domain || '');
      if (!domain) {
        sendResponse({ ok: false });
        return;
      }
      const prefs = await getRecognitionPrefs();
      const updated = { ...prefs.suppressedDomains };
      if (message.suppressed) {
        updated[domain] = true;
      } else {
        delete updated[domain];
      }
      await chrome.storage.local.set({ [RECOGNITION_SUPPRESSED_KEY]: updated });
      sendResponse({ ok: true });
    })();
    return true;
  }

  // 20. Global toggle from toolbar popup ("Show recognition dialog when I visit saved sites")
  if (message.type === 'AEGIS_RECOGNITION_SET_GLOBAL_ENABLED') {
    (async () => {
      const enabled = Boolean(message.enabled);
      await chrome.storage.local.set({ [RECOGNITION_ENABLED_KEY]: enabled });
      if (!enabled) {
        closeActiveRecognitionDialog();
      }
      sendResponse({ ok: true, enabled });
    })();
    return true;
  }

  // 10. AbortSignal from page closes pending approval popup
  if (message.type === 'AEGIS_WEBAUTHN_ABORT') {
    const pending = pendingApprovals.get(message.requestId);
    if (pending) {
      pendingApprovals.delete(message.requestId);
      if (pending.windowId) {
        chrome.windows.remove(pending.windowId, () => {
          void chrome.runtime.lastError;
        });
      }
    }
    return false;
  }

  // 11. Site accepted newly registered passkey -> mark linked Website Vault entry Registered
  if (message.type === 'AEGIS_REGISTRATION_ACCEPTED') {
    (async () => {
      try {
        const vaultState = await syncVaultFromBackend(false);
        if (vaultState.authenticated) {
          await extensionApi.recordCredentialEvent({
            eventType: 'REGISTER_SUCCESS',
            websiteVaultId: message.websiteVaultId || null,
            origin: message.origin,
            rpId: message.rpId,
            credentialId: message.credentialId,
            transports: ['internal', 'hybrid'],
          });
          await syncVaultFromBackend(true);
        }
      } catch {
        // Ignore if backend is offline or no matching vault entry exists
      }
    })();
    return false;
  }

  // 11. Legacy ceremony event handler preserved
  if (message.type === 'AEGIS_WEBAUTHN_CEREMONY_EVENT') {
    (async () => {
      try {
        const state = await syncVaultFromBackend(false);
        if (!state.authenticated) {
          sendResponse({ ok: false, authenticated: false });
          return;
        }
        const updated = await extensionApi.recordCredentialEvent({
          eventType: message.eventType,
          origin: message.origin,
          rpId: message.rpId,
          credentialId: message.credentialId || null,
          transports: Array.isArray(message.transports) ? message.transports : null,
          errorMessage: message.errorMessage || null,
        });
        await syncVaultFromBackend(true);
        sendResponse({ ok: true, updated });
      } catch (err) {
        sendResponse({
          ok: false,
          error: err.message || 'Could not record WebAuthn ceremony event.',
        });
      }
    })();
    return true;
  }

  return false;
});
