/**
 * AegisKey Extension Popup Controller (Native ES Module)
 * Allows loading browser-extension/ directly in chrome://extensions (Load unpacked)
 * without requiring an external build step.
 */

import { evaluateMasterPasswordStrength } from './vault-crypto.js';

const STATUS_OPTIONS = [
  'User reported enabled',
  'User reported disabled',
  'Not configured',
  'Verification unavailable',
];

function mapLegacyStatus(raw) {
  if (!raw) return 'Not configured';
  if (raw === 'Passkey Enabled') return 'User reported enabled';
  if (raw === 'Not Enabled') return 'User reported disabled';
  if (raw === 'Not Sure') return 'Verification unavailable';
  return raw;
}

const root = document.getElementById('popup-root');

const state = {
  loading: true,
  authenticated: false,
  expired: false,
  user: null,
  hostname: '',
  isHttps: true,
  matches: [],
  vaultStatus: {
    initialized: false,
    unlocked: false,
    autoLockMinutes: 5,
    credentialCount: 0,
  },
  recognitionDialogEnabled: true,
  vaultError: '',
  vaultNotice: '',
  error: '',
};

function openExternalUrl(url) {
  chrome.runtime.sendMessage({ type: 'AEGIS_OPEN_URL', url });
}

function loadPopupState(forceRefresh = false) {
  state.loading = true;
  state.error = '';
  renderPopup();

  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const activeTab = tabs && tabs[0];
    let currentHost = '';
    let httpsFlag = true;
    if (activeTab && activeTab.url) {
      try {
        const parsed = new URL(activeTab.url);
        currentHost = parsed.hostname;
        httpsFlag = parsed.protocol === 'https:';
      } catch {
        currentHost = '';
      }
    }
    state.hostname = currentHost;
    state.isHttps = httpsFlag;

    chrome.runtime.sendMessage(
      {
        type: 'AEGIS_GET_POPUP_STATE',
        hostname: currentHost,
        forceRefresh,
      },
      (res) => {
        state.loading = false;
        if (chrome.runtime.lastError || !res) {
          state.error = 'Could not communicate with AegisKey extension service worker.';
          renderPopup();
          return;
        }
        if (!res.ok) {
          state.error = res.error || 'Could not reach AegisKey backend at http://localhost:8080.';
          state.authenticated = false;
          renderPopup();
          return;
        }
        state.authenticated = Boolean(res.authenticated);
        state.expired = Boolean(res.expired);
        state.user = res.user || null;
        state.matches = Array.isArray(res.matches) ? res.matches : [];
        if (res.vaultStatus) {
          state.vaultStatus = res.vaultStatus;
        }
        if (typeof res.recognitionDialogEnabled === 'boolean') {
          state.recognitionDialogEnabled = res.recognitionDialogEnabled;
        }
        renderPopup();
      }
    );
  });
}

function renderPopup() {
  if (!root) return;
  root.textContent = '';

  const shell = document.createElement('div');
  shell.className = 'ext-shell';

  // 1. Header
  const header = document.createElement('header');
  header.className = 'ext-header';

  const brand = document.createElement('div');
  brand.className = 'ext-brand';
  const badge = document.createElement('span');
  badge.className = 'ext-logo-badge';
  badge.textContent = '✓';
  const brandText = document.createElement('div');
  const title = document.createElement('span');
  title.className = 'ext-brand-title';
  title.textContent = 'AegisKey';
  const sub = document.createElement('span');
  sub.className = 'ext-brand-sub';
  sub.textContent = 'Passkey Vault';
  brandText.appendChild(title);
  brandText.appendChild(sub);
  brand.appendChild(badge);
  brand.appendChild(brandText);

  const headerActions = document.createElement('div');
  headerActions.className = 'ext-header-actions';

  const refreshBtn = document.createElement('button');
  refreshBtn.type = 'button';
  refreshBtn.className = 'ext-icon-btn';
  refreshBtn.textContent = 'Refresh';
  refreshBtn.addEventListener('click', () => loadPopupState(true));
  headerActions.appendChild(refreshBtn);

  if (state.authenticated) {
    const signOutBtn = document.createElement('button');
    signOutBtn.type = 'button';
    signOutBtn.className = 'ext-icon-btn';
    signOutBtn.textContent = 'Sign Out';
    signOutBtn.addEventListener('click', () => {
      chrome.runtime.sendMessage({ type: 'AEGIS_EXTENSION_LOGOUT' }, () => {
        state.authenticated = false;
        state.user = null;
        state.matches = [];
        renderPopup();
      });
    });
    headerActions.appendChild(signOutBtn);
  }

  header.appendChild(brand);
  header.appendChild(headerActions);
  shell.appendChild(header);

  if (state.error) {
    const errAlert = document.createElement('div');
    errAlert.className = 'ext-alert ext-alert-error';
    errAlert.textContent = state.error;
    shell.appendChild(errAlert);
  }

  // 1B. Encrypted Passkey Vault Card (Zero-Knowledge Master Password Setup / Unlock / Lock)
  const vaultCard = document.createElement('section');
  vaultCard.className = 'ext-card';
  const vaultTitle = document.createElement('h2');
  vaultTitle.className = 'ext-card-title';
  vaultTitle.textContent = 'Encrypted Passkey Vault';
  vaultCard.appendChild(vaultTitle);

  if (state.vaultError) {
    const vErr = document.createElement('div');
    vErr.className = 'ext-alert ext-alert-error';
    vErr.textContent = state.vaultError;
    vaultCard.appendChild(vErr);
  }
  if (state.vaultNotice) {
    const vNote = document.createElement('div');
    vNote.className = 'ext-alert ext-alert-info';
    vNote.textContent = state.vaultNotice;
    vaultCard.appendChild(vNote);
  }

  const vs = state.vaultStatus || {
    initialized: false,
    unlocked: false,
    autoLockMinutes: 5,
    credentialCount: 0,
  };

  if (!vs.initialized) {
    const setupHint = document.createElement('p');
    setupHint.style.cssText = 'font-size:11.5px;color:#cbd5e1;margin:0 0 8px;';
    setupHint.textContent =
      'Create a master password (min 10 chars) to encrypt your passkey private keys locally.';
    vaultCard.appendChild(setupHint);

    const setupForm = document.createElement('form');
    setupForm.style.cssText = 'display:flex;flex-direction:column;gap:6px;';

    const pwInput = document.createElement('input');
    pwInput.type = 'password';
    pwInput.placeholder = 'Master password (min 10 chars)';
    pwInput.className = 'ext-input';
    pwInput.required = true;

    const confirmInput = document.createElement('input');
    confirmInput.type = 'password';
    confirmInput.placeholder = 'Confirm master password';
    confirmInput.className = 'ext-input';
    confirmInput.required = true;

    const strengthWrap = document.createElement('div');
    strengthWrap.style.cssText = 'font-size:11px;color:#93c5fd;';
    strengthWrap.textContent = 'Strength: Enter at least 10 characters';

    const strengthBarTrack = document.createElement('div');
    strengthBarTrack.style.cssText =
      'height:5px;border-radius:999px;background:rgba(148,163,184,0.25);overflow:hidden;';
    const strengthBarFill = document.createElement('div');
    strengthBarFill.style.cssText =
      'height:100%;width:0%;background:#ef4444;transition:width 0.15s,background 0.15s;';
    strengthBarTrack.appendChild(strengthBarFill);

    pwInput.addEventListener('input', () => {
      const info = evaluateMasterPasswordStrength(pwInput.value);
      const widths = ['0%', '25%', '50%', '75%', '100%'];
      const colors = ['#ef4444', '#f59e0b', '#eab308', '#3b82f6', '#10b981'];
      strengthBarFill.style.width = widths[info.score] || '0%';
      strengthBarFill.style.background = colors[info.score] || '#ef4444';
      strengthWrap.textContent = `Strength: ${info.label}${
        info.reason ? ' — ' + info.reason : ''
      }`;
    });

    const setupBtn = document.createElement('button');
    setupBtn.type = 'submit';
    setupBtn.className = 'ext-btn ext-btn-primary';
    setupBtn.textContent = 'Create Master Password';

    setupForm.addEventListener('submit', (e) => {
      e.preventDefault();
      state.vaultError = '';
      state.vaultNotice = '';
      const info = evaluateMasterPasswordStrength(pwInput.value);
      if (!info.valid) {
        state.vaultError = info.reason;
        renderPopup();
        return;
      }
      if (pwInput.value !== confirmInput.value) {
        state.vaultError = 'Master password and confirmation do not match.';
        renderPopup();
        return;
      }
      setupBtn.disabled = true;
      setupBtn.textContent = 'Deriving Key...';
      chrome.runtime.sendMessage(
        {
          type: 'AEGIS_VAULT_SETUP',
          masterPassword: pwInput.value,
          autoLockMinutes: 5,
        },
        (res) => {
          if (res && res.ok) {
            state.vaultStatus = res.vaultStatus;
            state.vaultNotice =
              res.migratedCount > 0
                ? `Vault encrypted & unlocked (${res.migratedCount} passkey migrated).`
                : 'Encrypted vault created and unlocked.';
          } else {
            state.vaultError = (res && res.error) || 'Could not set up vault.';
          }
          renderPopup();
        }
      );
    });

    setupForm.appendChild(pwInput);
    setupForm.appendChild(confirmInput);
    setupForm.appendChild(strengthBarTrack);
    setupForm.appendChild(strengthWrap);
    setupForm.appendChild(setupBtn);
    vaultCard.appendChild(setupForm);
  } else if (!vs.unlocked) {
    vaultCard.appendChild(buildKvRow('Status', 'Locked'));
    vaultCard.appendChild(buildKvRow('Encrypted Passkeys', String(vs.credentialCount || 0)));

    const unlockForm = document.createElement('form');
    unlockForm.style.cssText = 'display:flex;flex-direction:column;gap:6px;margin-top:8px;';

    const pwInput = document.createElement('input');
    pwInput.type = 'password';
    pwInput.placeholder = 'Enter master password';
    pwInput.className = 'ext-input';
    pwInput.required = true;

    const unlockBtn = document.createElement('button');
    unlockBtn.type = 'submit';
    unlockBtn.className = 'ext-btn ext-btn-primary';
    unlockBtn.textContent = 'Unlock Vault';

    unlockForm.addEventListener('submit', (e) => {
      e.preventDefault();
      state.vaultError = '';
      state.vaultNotice = '';
      unlockBtn.disabled = true;
      unlockBtn.textContent = 'Unlocking...';
      chrome.runtime.sendMessage(
        {
          type: 'AEGIS_VAULT_UNLOCK',
          masterPassword: pwInput.value,
        },
        (res) => {
          if (res && res.ok) {
            state.vaultStatus = res.vaultStatus;
            state.vaultNotice = 'Vault unlocked.';
          } else {
            state.vaultError = (res && res.error) || 'Incorrect master password.';
          }
          renderPopup();
        }
      );
    });

    unlockForm.appendChild(pwInput);
    unlockForm.appendChild(unlockBtn);
    vaultCard.appendChild(unlockForm);
  } else {
    vaultCard.appendChild(buildKvRow('Status', 'Unlocked'));
    vaultCard.appendChild(buildKvRow('Encrypted Passkeys', String(vs.credentialCount || 0)));
    vaultCard.appendChild(
      buildKvRow(
        'Last Synced',
        vs.lastSyncedAt ? new Date(vs.lastSyncedAt).toLocaleTimeString() : 'Not synced yet'
      )
    );
    if (vs.pendingSyncCount > 0) {
      vaultCard.appendChild(buildKvRow('Queued Offline', String(vs.pendingSyncCount)));
    }

    const autoLockRow = document.createElement('div');
    autoLockRow.className = 'ext-kv-row';
    const autoLockLabel = document.createElement('span');
    autoLockLabel.className = 'ext-k';
    autoLockLabel.textContent = 'Auto-Lock Timer';
    const autoLockSelect = document.createElement('select');
    autoLockSelect.className = 'ext-status-select';
    [1, 5, 15, 30].forEach((mins) => {
      const opt = document.createElement('option');
      opt.value = String(mins);
      opt.textContent = `${mins} min`;
      if (Number(vs.autoLockMinutes) === mins) opt.selected = true;
      autoLockSelect.appendChild(opt);
    });
    autoLockSelect.addEventListener('change', (e) => {
      chrome.runtime.sendMessage(
        {
          type: 'AEGIS_VAULT_SET_AUTOLOCK',
          autoLockMinutes: Number(e.target.value),
        },
        (res) => {
          if (res && res.ok && res.vaultStatus) {
            state.vaultStatus = res.vaultStatus;
            renderPopup();
          }
        }
      );
    });
    autoLockRow.appendChild(autoLockLabel);
    autoLockRow.appendChild(autoLockSelect);
    vaultCard.appendChild(autoLockRow);

    const recToggleLabel = document.createElement('label');
    recToggleLabel.style.cssText =
      'display:flex;align-items:center;gap:8px;margin-top:8px;font-size:11.5px;color:#cbd5e1;cursor:pointer;';
    const recToggleInput = document.createElement('input');
    recToggleInput.type = 'checkbox';
    recToggleInput.id = 'toggle-recognition-dialog';
    recToggleInput.checked = state.recognitionDialogEnabled !== false;
    recToggleInput.addEventListener('change', (e) => {
      const enabled = Boolean(e.target.checked);
      state.recognitionDialogEnabled = enabled;
      chrome.runtime.sendMessage(
        { type: 'AEGIS_RECOGNITION_SET_GLOBAL_ENABLED', enabled },
        () => {
          void chrome.runtime.lastError;
        }
      );
    });
    const recToggleText = document.createElement('span');
    recToggleText.textContent = 'Show recognition dialog when I visit saved sites';
    recToggleLabel.appendChild(recToggleInput);
    recToggleLabel.appendChild(recToggleText);
    vaultCard.appendChild(recToggleLabel);

    const vaultBtnRow = document.createElement('div');
    vaultBtnRow.className = 'ext-btn-grid';
    vaultBtnRow.style.marginTop = '8px';

    const syncBtn = document.createElement('button');
    syncBtn.type = 'button';
    syncBtn.className = 'ext-btn ext-btn-primary';
    syncBtn.textContent = 'Sync Now';
    syncBtn.addEventListener('click', () => {
      syncBtn.disabled = true;
      syncBtn.textContent = 'Syncing...';
      chrome.runtime.sendMessage({ type: 'AEGIS_VAULT_SYNC_NOW' }, (res) => {
        if (res && res.vaultStatus) {
          state.vaultStatus = res.vaultStatus;
        }
        state.vaultNotice = res && res.ok ? 'Vault synced with server.' : 'Offline — changes queued.';
        state.vaultError = '';
        renderPopup();
      });
    });

    const lockBtn = document.createElement('button');
    lockBtn.type = 'button';
    lockBtn.className = 'ext-btn';
    lockBtn.textContent = 'Lock Vault';
    lockBtn.addEventListener('click', () => {
      chrome.runtime.sendMessage({ type: 'AEGIS_VAULT_LOCK' }, (res) => {
        if (res && res.ok && res.vaultStatus) {
          state.vaultStatus = res.vaultStatus;
          state.vaultNotice = 'Vault locked.';
          state.vaultError = '';
          renderPopup();
        }
      });
    });
    vaultBtnRow.appendChild(syncBtn);
    vaultBtnRow.appendChild(lockBtn);
    vaultCard.appendChild(vaultBtnRow);

    // List stored encrypted passkeys with Delete button
    if (Array.isArray(vs.credentials) && vs.credentials.length > 0) {
      const credListEl = document.createElement('div');
      credListEl.style.cssText = 'display:flex;flex-direction:column;gap:6px;margin-top:10px;';
      vs.credentials.forEach((cred) => {
        const row = document.createElement('div');
        row.style.cssText =
          'display:flex;justify-content:space-between;align-items:center;gap:8px;padding:6px 8px;border-radius:8px;background:rgba(15,23,42,0.7);border:1px solid rgba(148,163,184,0.2);';
        const info = document.createElement('div');
        info.style.cssText = 'display:flex;flex-direction:column;min-width:0;';
        const title = document.createElement('strong');
        title.style.cssText = 'font-size:12px;color:#f8fafc;overflow:hidden;text-overflow:ellipsis;';
        title.textContent = cred.nickname || cred.displayName;
        const meta = document.createElement('span');
        meta.style.cssText = 'font-size:11px;color:#94a3b8;';
        meta.textContent = `${cred.rpId} · count ${cred.signCount}`;
        info.appendChild(title);
        info.appendChild(meta);

        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'ext-icon-btn';
        delBtn.style.cssText = 'color:#fca5a5;border-color:rgba(248,113,113,0.4);padding:4px 8px;';
        delBtn.textContent = 'Delete';
        delBtn.addEventListener('click', () => {
          delBtn.disabled = true;
          chrome.runtime.sendMessage(
            {
              type: 'AEGIS_VAULT_DELETE_CREDENTIAL',
              credentialId: cred.credentialId,
            },
            (res) => {
              if (res && res.vaultStatus) {
                state.vaultStatus = res.vaultStatus;
                state.vaultNotice = `Deleted passkey for ${cred.rpId}.`;
              }
              renderPopup();
            }
          );
        });

        row.appendChild(info);
        row.appendChild(delBtn);
        credListEl.appendChild(row);
      });
      vaultCard.appendChild(credListEl);
    }
  }

  shell.appendChild(vaultCard);

  // 2. Current Website Card
  const siteCard = document.createElement('section');
  siteCard.className = 'ext-card';
  const siteTitle = document.createElement('h2');
  siteTitle.className = 'ext-card-title';
  siteTitle.textContent = 'Current Website';
  const siteRow = document.createElement('div');
  siteRow.className = 'ext-site-row';
  const hostSpan = document.createElement('span');
  hostSpan.className = 'ext-hostname';
  hostSpan.textContent = state.hostname || 'Active Browser Tab';
  const secPill = document.createElement('span');
  secPill.className = `ext-sec-pill ${
    state.isHttps ? 'ext-sec-https' : 'ext-sec-http'
  }`;
  secPill.textContent = state.isHttps ? 'HTTPS Secure' : 'HTTP / Local';
  siteRow.appendChild(hostSpan);
  siteRow.appendChild(secPill);
  siteCard.appendChild(siteTitle);
  siteCard.appendChild(siteRow);
  shell.appendChild(siteCard);

  // 3. Authenticated vs Sign-In View
  if (state.loading && !state.authenticated) {
    const loadingCard = document.createElement('section');
    loadingCard.className = 'ext-card';
    const loadingTitle = document.createElement('h2');
    loadingTitle.className = 'ext-card-title';
    loadingTitle.textContent = 'Checking Session';
    const loadingCopy = document.createElement('p');
    loadingCopy.className = 'ext-hint';
    loadingCopy.textContent = 'Connecting to AegisKey...';
    loadingCard.appendChild(loadingTitle);
    loadingCard.appendChild(loadingCopy);
    shell.appendChild(loadingCard);
  } else if (!state.authenticated) {
    const loginCard = document.createElement('section');
    loginCard.className = 'ext-card';
    const loginTitle = document.createElement('h2');
    loginTitle.className = 'ext-card-title';
    loginTitle.textContent = state.expired
      ? 'Session Expired — Sign In'
      : 'Sign In to AegisKey';
    loginCard.appendChild(loginTitle);

    const form = document.createElement('form');
    form.className = 'ext-form';

    const emailInput = document.createElement('input');
    emailInput.type = 'email';
    emailInput.className = 'ext-input';
    emailInput.placeholder = 'Email address (e.g., student@crypto.edu)';
    emailInput.required = true;

    const passInput = document.createElement('input');
    passInput.type = 'password';
    passInput.className = 'ext-input';
    passInput.placeholder = 'Password';
    passInput.required = true;

    const submitBtn = document.createElement('button');
    submitBtn.type = 'submit';
    submitBtn.className = 'ext-btn ext-btn-primary';
    submitBtn.textContent = 'Sign In';

    form.addEventListener('submit', (e) => {
      e.preventDefault();
      state.error = '';
      chrome.runtime.sendMessage(
        {
          type: 'AEGIS_EXTENSION_LOGIN',
          email: emailInput.value,
          password: passInput.value,
          hostname: state.hostname,
        },
        (res) => {
          if (!res || !res.ok) {
            state.error = res?.error || 'Invalid email or password.';
            renderPopup();
            return;
          }
          state.authenticated = true;
          state.user = res.user;
          state.matches = res.matches || [];
          if (res.vaultStatus) {
            state.vaultStatus = res.vaultStatus;
          }
          renderPopup();
        }
      );
    });

    form.appendChild(emailInput);
    form.appendChild(passInput);
    form.appendChild(submitBtn);
    loginCard.appendChild(form);
    shell.appendChild(loginCard);
  } else {
    const matchCard = document.createElement('section');
    matchCard.className = 'ext-card';
    const matchTitle = document.createElement('h2');
    matchTitle.className = 'ext-card-title';
    matchTitle.textContent = `Matched Website Vault Accounts (${state.matches.length})`;
    matchCard.appendChild(matchTitle);

    if (state.loading) {
      const p = document.createElement('p');
      p.textContent = 'Checking Website Vault...';
      matchCard.appendChild(p);
    } else if (state.matches.length === 0) {
      const info = document.createElement('div');
      info.className = 'ext-alert ext-alert-info';
      info.textContent = `No saved Website Vault entry matches "${
        state.hostname || 'this tab'
      }".`;
      matchCard.appendChild(info);

      const btnGrid = document.createElement('div');
      btnGrid.className = 'ext-btn-grid';
      const addSiteBtn = document.createElement('button');
      addSiteBtn.type = 'button';
      addSiteBtn.className = 'ext-btn ext-btn-primary';
      addSiteBtn.textContent = 'Manage Website Vault';
      addSiteBtn.addEventListener('click', () =>
        openExternalUrl('http://localhost:5173/websites')
      );
      const openDashBtn = document.createElement('button');
      openDashBtn.type = 'button';
      openDashBtn.className = 'ext-btn';
      openDashBtn.textContent = 'Open Dashboard';
      openDashBtn.addEventListener('click', () =>
        openExternalUrl('http://localhost:5173/dashboard')
      );
      btnGrid.appendChild(addSiteBtn);
      btnGrid.appendChild(openDashBtn);
      matchCard.appendChild(btnGrid);
    } else {
      state.matches.forEach((item) => {
        const block = document.createElement('div');
        block.className = 'ext-match-item';

        block.appendChild(buildKvRow('Website', item.websiteName));
        block.appendChild(buildKvRow('Matched Account', item.email));
        block.appendChild(
          buildKvRow('Credential Status', item.credentialStatus || 'Not Registered')
        );
        if (item.credentialIdRef) {
          const shortRef =
            item.credentialIdRef.length > 18
              ? `${item.credentialIdRef.slice(0, 10)}…${item.credentialIdRef.slice(-6)}`
              : item.credentialIdRef;
          block.appendChild(buildKvRow('Credential Ref', shortRef));
        }
        if (item.lastUsedAt) {
          block.appendChild(
            buildKvRow('Last Used', new Date(item.lastUsedAt).toLocaleString())
          );
        }

        const statusRow = document.createElement('div');
        statusRow.className = 'ext-kv-row';
        const statusK = document.createElement('span');
        statusK.className = 'ext-k';
        statusK.textContent = 'Passkey Status';
        const select = document.createElement('select');
        select.className = 'ext-status-select';
        const currentMapped = mapLegacyStatus(item.passkeyStatus);
        STATUS_OPTIONS.forEach((opt) => {
          const option = document.createElement('option');
          option.value = opt;
          option.textContent = opt;
          if (opt === currentMapped) option.selected = true;
          select.appendChild(option);
        });
        select.addEventListener('change', (e) => {
          chrome.runtime.sendMessage(
            {
              type: 'AEGIS_UPDATE_WEBSITE_STATUS',
              websiteId: item.id,
              passkeyStatus: e.target.value,
              hostname: state.hostname,
            },
            (res) => {
              if (res && res.ok) {
                state.matches = res.matches || [];
                renderPopup();
              }
            }
          );
        });
        statusRow.appendChild(statusK);
        statusRow.appendChild(select);
        block.appendChild(statusRow);

        const actions = document.createElement('div');
        actions.className = 'ext-btn-grid';

        const viewAccountBtn = document.createElement('button');
        viewAccountBtn.type = 'button';
        viewAccountBtn.className = 'ext-btn ext-btn-primary';
        viewAccountBtn.textContent = 'View Account';
        viewAccountBtn.addEventListener('click', () =>
          openExternalUrl('http://localhost:5173/websites')
        );
        actions.appendChild(viewAccountBtn);

        const manageBtn = document.createElement('button');
        manageBtn.type = 'button';
        manageBtn.className = 'ext-btn';
        manageBtn.textContent = item.securitySettingsUrl
          ? 'Manage Website'
          : 'Open Website';
        manageBtn.addEventListener('click', () =>
          openExternalUrl(item.securitySettingsUrl || item.websiteUrl)
        );
        actions.appendChild(manageBtn);

        block.appendChild(actions);
        matchCard.appendChild(block);
      });
    }
    shell.appendChild(matchCard);
  }

  // 4. Footer
  const footer = document.createElement('footer');
  footer.className = 'ext-footer';
  const userLabel = document.createElement('span');
  userLabel.textContent = state.user
    ? `Account: ${state.user.email}`
    : 'Not signed in';
  const dashBtn = document.createElement('button');
  dashBtn.type = 'button';
  dashBtn.className = 'ext-icon-btn';
  dashBtn.textContent = 'Open Dashboard';
  dashBtn.addEventListener('click', () =>
    openExternalUrl('http://localhost:5173/dashboard')
  );
  footer.appendChild(userLabel);
  footer.appendChild(dashBtn);
  shell.appendChild(footer);

  root.appendChild(shell);
}

function buildKvRow(keyText, valText) {
  const row = document.createElement('div');
  row.className = 'ext-kv-row';
  const k = document.createElement('span');
  k.className = 'ext-k';
  k.textContent = keyText;
  const v = document.createElement('span');
  v.className = 'ext-v';
  v.textContent = valText || '';
  row.appendChild(k);
  row.appendChild(v);
  return row;
}

loadPopupState(false);
