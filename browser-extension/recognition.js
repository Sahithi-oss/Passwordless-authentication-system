/**
 * AegisKey Automatic Recognition Dialog Controller
 *
 * Purely informational + optional vault unlock helper.
 * NEVER signs WebAuthn challenges and has NO Approve button.
 * Never logs passwords, keys, or secrets.
 */

const websiteEl = document.getElementById('rec-website');
const accountEl = document.getElementById('rec-account');
const statusEl = document.getElementById('rec-status');
const unlockedNotice = document.getElementById('rec-unlocked-notice');
const lockedWrap = document.getElementById('rec-locked-wrap');
const errorEl = document.getElementById('rec-error');
const unlockForm = document.getElementById('rec-unlock-form');
const passwordInput = document.getElementById('rec-vault-password');
const unlockBtn = document.getElementById('rec-vault-unlock');
const dontShowCheckbox = document.getElementById('rec-dont-show');
const closeBtn = document.getElementById('rec-btn-close');

let currentDomainKey = '';
let autoCloseTimer = null;

function showUnlockedState(scheduleAutoClose) {
  lockedWrap.style.display = 'none';
  errorEl.style.display = 'none';
  unlockedNotice.textContent = 'Vault unlocked. Click Sign in with passkey on the page.';
  unlockedNotice.style.display = 'block';
  if (scheduleAutoClose) {
    if (autoCloseTimer) clearTimeout(autoCloseTimer);
    autoCloseTimer = setTimeout(() => {
      window.close();
    }, 3000);
  }
}

function showLockedState() {
  unlockedNotice.style.display = 'none';
  lockedWrap.style.display = 'block';
}

closeBtn.addEventListener('click', () => {
  if (autoCloseTimer) clearTimeout(autoCloseTimer);
  window.close();
});

dontShowCheckbox.addEventListener('change', () => {
  if (!currentDomainKey) return;
  chrome.runtime.sendMessage(
    {
      type: 'AEGIS_RECOGNITION_SET_SUPPRESSED',
      domain: currentDomainKey,
      suppressed: Boolean(dontShowCheckbox.checked),
    },
    () => {
      void chrome.runtime.lastError;
    }
  );
});

unlockForm.addEventListener('submit', (e) => {
  e.preventDefault();
  errorEl.style.display = 'none';
  const pw = passwordInput.value;
  if (!pw) {
    errorEl.textContent = 'Incorrect master password.';
    errorEl.style.display = 'block';
    return;
  }

  unlockBtn.disabled = true;
  unlockBtn.textContent = 'Unlocking...';

  chrome.runtime.sendMessage(
    {
      type: 'AEGIS_VAULT_UNLOCK',
      masterPassword: pw,
    },
    (res) => {
      unlockBtn.disabled = false;
      unlockBtn.textContent = 'Unlock Vault';

      if (chrome.runtime.lastError || !res || !res.ok) {
        errorEl.textContent = 'Incorrect master password.';
        errorEl.style.display = 'block';
        return;
      }

      passwordInput.value = '';
      showUnlockedState(true);
    }
  );
});

chrome.runtime.sendMessage({ type: 'AEGIS_GET_RECOGNITION_INFO' }, (res) => {
  if (chrome.runtime.lastError || !res || !res.ok || !res.info) {
    window.close();
    return;
  }
  const { info, vaultStatus } = res;
  currentDomainKey = info.domainKey || '';
  websiteEl.textContent = info.websiteName || info.hostname || '—';
  accountEl.textContent = info.account || '—';
  statusEl.textContent = info.credentialStatus || 'Authentication Available';

  if (vaultStatus && vaultStatus.unlocked) {
    showUnlockedState(false);
  } else {
    showLockedState();
  }
});
