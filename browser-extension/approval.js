/**
 * AegisKey Phase 4 — Approval Popup Controller with Master Password Unlock Gate
 *
 * If the encrypted vault is locked (or not yet set up), prompts for the master password
 * first before enabling Approve. Never logs passwords or derived keys.
 */

import { evaluateMasterPasswordStrength } from './vault-crypto.js';

const params = new URLSearchParams(window.location.search);
const requestId = params.get('requestId');

const subtitleEl = document.getElementById('operation-subtitle');
const badgeEl = document.getElementById('operation-badge');
const recWebsiteEl = document.getElementById('rec-website');
const recVaultAccountEl = document.getElementById('rec-vault-account');
const recStatusEl = document.getElementById('rec-status');
const headingEl = document.getElementById('prompt-heading');
const descEl = document.getElementById('prompt-description');
const rpIdEl = document.getElementById('meta-rpid');
const originEl = document.getElementById('meta-origin');
const accountEl = document.getElementById('meta-account');
const typeEl = document.getElementById('meta-type');
const rowAccountEl = document.getElementById('row-account');
const pickerWrap = document.getElementById('account-picker-wrap');
const pickerList = document.getElementById('account-picker-list');
const noCredNotice = document.getElementById('no-cred-notice');

const vaultGateWrap = document.getElementById('vault-gate-wrap');
const vaultGateTitle = document.getElementById('vault-gate-title');
const vaultGateError = document.getElementById('vault-gate-error');
const vaultGateForm = document.getElementById('vault-gate-form');
const vaultGatePassword = document.getElementById('vault-gate-password');
const vaultGateConfirm = document.getElementById('vault-gate-confirm');
const vaultGateStrength = document.getElementById('vault-gate-strength');
const vaultGateSubmit = document.getElementById('vault-gate-submit');

const approveBtn = document.getElementById('btn-approve');
const nativeBtn = document.getElementById('btn-native');
const cancelBtn = document.getElementById('btn-cancel');

let selectedCredentialId = null;
let currentRequest = null;

function sendDecision(decision) {
  approveBtn.disabled = true;
  nativeBtn.disabled = true;
  cancelBtn.disabled = true;
  chrome.runtime.sendMessage(
    {
      type: 'AEGIS_APPROVAL_DECISION',
      requestId,
      decision,
      selectedCredentialId,
    },
    () => {
      window.close();
    }
  );
}

approveBtn.addEventListener('click', () => sendDecision('APPROVE'));
nativeBtn.addEventListener('click', () => sendDecision('FALLBACK_NATIVE'));
cancelBtn.addEventListener('click', () => sendDecision('CANCEL'));

function showVaultGateError(msg) {
  vaultGateError.textContent = msg;
  vaultGateError.style.display = 'block';
}

function updateApproveAvailability() {
  if (!currentRequest) {
    approveBtn.disabled = true;
    return;
  }
  const isCreate = currentRequest.operation === 'create';
  const hasCandidates =
    isCreate ||
    (Array.isArray(currentRequest.candidateCredentials) &&
      currentRequest.candidateCredentials.length > 0);
  approveBtn.disabled = !currentRequest.vaultUnlocked || !hasCandidates;
}

function configureVaultGate(req) {
  if (req.vaultUnlocked) {
    vaultGateWrap.style.display = 'none';
    updateApproveAvailability();
    return;
  }

  vaultGateWrap.style.display = 'block';
  vaultGateError.style.display = 'none';
  approveBtn.disabled = true;

  if (!req.vaultInitialized) {
    vaultGateTitle.textContent = 'Set Up Master Password to Encrypt Passkeys';
    vaultGateConfirm.style.display = 'block';
    vaultGateConfirm.required = true;
    vaultGateStrength.style.display = 'block';
    vaultGateSubmit.textContent = 'Create Master Password & Unlock';
  } else {
    vaultGateTitle.textContent = 'Vault Locked — Enter Master Password';
    vaultGateConfirm.style.display = 'none';
    vaultGateConfirm.required = false;
    vaultGateStrength.style.display = 'none';
    vaultGateSubmit.textContent = 'Unlock Vault';
  }
}

vaultGatePassword.addEventListener('input', () => {
  if (!currentRequest || currentRequest.vaultInitialized) return;
  const info = evaluateMasterPasswordStrength(vaultGatePassword.value);
  vaultGateStrength.textContent = `Strength: ${info.label}${info.reason ? ' — ' + info.reason : ''}`;
});

vaultGateForm.addEventListener('submit', (e) => {
  e.preventDefault();
  if (!currentRequest) return;
  vaultGateError.style.display = 'none';

  const pw = vaultGatePassword.value;
  const isSetup = !currentRequest.vaultInitialized;

  if (isSetup) {
    const info = evaluateMasterPasswordStrength(pw);
    if (!info.valid) {
      showVaultGateError(info.reason);
      return;
    }
    if (pw !== vaultGateConfirm.value) {
      showVaultGateError('Master password and confirmation do not match.');
      return;
    }
  } else if (!pw) {
    showVaultGateError('Incorrect master password.');
    return;
  }

  vaultGateSubmit.disabled = true;
  vaultGateSubmit.textContent = isSetup ? 'Encrypting Vault...' : 'Unlocking...';

  chrome.runtime.sendMessage(
    {
      type: isSetup ? 'AEGIS_VAULT_SETUP' : 'AEGIS_VAULT_UNLOCK',
      masterPassword: pw,
    },
    (res) => {
      vaultGateSubmit.disabled = false;
      vaultGateSubmit.textContent = isSetup ? 'Create Master Password & Unlock' : 'Unlock Vault';

      if (chrome.runtime.lastError || !res || !res.ok) {
        showVaultGateError((res && res.error) || 'Incorrect master password.');
        return;
      }

      vaultGatePassword.value = '';
      vaultGateConfirm.value = '';
      currentRequest.vaultInitialized = true;
      currentRequest.vaultUnlocked = true;
      configureVaultGate(currentRequest);
    }
  );
});

if (!requestId) {
  headingEl.textContent = 'Invalid passkey request';
  approveBtn.disabled = true;
} else {
  chrome.runtime.sendMessage(
    {
      type: 'AEGIS_GET_APPROVAL_REQUEST',
      requestId,
    },
    (res) => {
      if (chrome.runtime.lastError || !res || !res.ok || !res.request) {
        headingEl.textContent = 'Request expired or not found';
        approveBtn.disabled = true;
        return;
      }

      const req = res.request;
      currentRequest = req;
      const isCreate = req.operation === 'create';

      subtitleEl.textContent = isCreate ? 'Create Passkey' : 'Sign In with Passkey';
      badgeEl.textContent = isCreate ? 'Registration' : 'Authentication';

      const recognized = req.recognizedSite || {};
      recWebsiteEl.textContent = recognized.websiteName || req.rpId;
      recVaultAccountEl.textContent = recognized.vaultAccount || 'Not linked';
      recStatusEl.textContent =
        recognized.credentialStatus ||
        (isCreate ? 'Not Registered' : 'Authentication Available');

      headingEl.textContent = isCreate
        ? `Create passkey for ${req.rpId}?`
        : `Sign in to ${req.rpId} with passkey?`;
      descEl.textContent = isCreate
        ? 'AegisKey will create a new passkey and save it securely in your vault.'
        : 'Choose the passkey account you want to sign in with.';

      rpIdEl.textContent = req.rpId;
      originEl.textContent = req.origin;
      accountEl.textContent = req.accountLabel;
      typeEl.textContent = isCreate ? 'Create a new passkey' : 'Sign in with a passkey';

      if (!isCreate) {
        const candidates = Array.isArray(req.candidateCredentials)
          ? req.candidateCredentials
          : [];

        if (candidates.length === 0) {
          noCredNotice.style.display = 'block';
          approveBtn.disabled = true;
        } else {
          rowAccountEl.style.display = 'none';
          pickerWrap.style.display = 'block';
          selectedCredentialId = req.preselectedCredentialId || candidates[0].credentialId;

          candidates.forEach((cand) => {
            const label = document.createElement('label');
            label.style.cssText =
              'display:flex;align-items:center;gap:8px;padding:8px 10px;border-radius:8px;background:rgba(30,41,59,0.85);border:1px solid rgba(96,165,250,0.35);cursor:pointer;font-size:12.5px;';

            const radio = document.createElement('input');
            radio.type = 'radio';
            radio.name = 'aegis-account';
            radio.value = cand.credentialId;
            radio.checked = cand.credentialId === selectedCredentialId;
            radio.addEventListener('change', () => {
              selectedCredentialId = cand.credentialId;
            });

            const textWrap = document.createElement('div');
            textWrap.style.cssText = 'display:flex;flex-direction:column;';
            const primaryLine = document.createElement('strong');
            primaryLine.textContent = cand.userName || cand.userDisplayName || 'Saved Passkey';
            const metaLine = document.createElement('span');
            metaLine.style.cssText = 'font-size:11px;color:#94a3b8;';
            const uses = cand.signCount ?? 0;
            metaLine.textContent = `Used ${uses} time${uses === 1 ? '' : 's'}${
              cand.linkedVault ? ' · Linked to Vault' : ''
            }`;

            textWrap.appendChild(primaryLine);
            textWrap.appendChild(metaLine);
            label.appendChild(radio);
            label.appendChild(textWrap);
            pickerList.appendChild(label);
          });
        }
      }

      configureVaultGate(req);
    }
  );
}
