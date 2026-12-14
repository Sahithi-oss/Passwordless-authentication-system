import React, { useState } from 'react';
import { useAuth } from '../hooks/useAuth';
import { isWebAuthnSupported } from '../utils/webauthn';
import { FingerprintIcon, DeviceIcon, ShieldCheckIcon } from './Icons';

export default function PasskeyRegisterCard({ onSuccess, compact = false }) {
  const { user, registerPasskey, showNotification } = useAuth();
  const [credentialName, setCredentialName] = useState('');
  const [attachment, setAttachment] = useState('any');
  const [submitting, setSubmitting] = useState(false);
  const [localStatus, setLocalStatus] = useState(null);

  const webAuthnAvailable = isWebAuthnSupported();

  const handleEnrollPasskey = async (e) => {
    e.preventDefault();
    setLocalStatus(null);
    setSubmitting(true);

    const chosenName =
      credentialName.trim() ||
      (attachment === 'platform' ? 'This Device Passkey' : 'Security Key');

    try {
      const result = await registerPasskey({
        email: user?.email,
        credentialName: chosenName,
        authenticatorAttachment: attachment,
      });

      setCredentialName('');
      const msg = `Passkey "${result.credential?.displayName || chosenName}" registered successfully.`;
      setLocalStatus({ type: 'success', text: msg });
      showNotification('success', msg);

      if (onSuccess) {
        onSuccess(result);
      }
    } catch (err) {
      setLocalStatus({ type: 'error', text: err.message });
      showNotification('error', err.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className={`surface-panel passkey-enroll-card ${compact ? 'surface-compact' : ''}`}>
      <div className="passkey-enroll-top">
        <div className="passkey-enroll-title-group">
          <div className="icon-feature-badge icon-badge-indigo">
            <FingerprintIcon size={22} />
          </div>
          <div>
            <span className="eyebrow-tag">Passkey Setup</span>
            <h3 className="panel-title">Register a New Passkey</h3>
            <p className="panel-subtitle">
              Add your device for fast, passwordless sign-in using biometrics or PIN.
            </p>
          </div>
        </div>
        <span className="crypto-badge">Device Protected</span>
      </div>

      {/* Visual 3-Step Guide */}
      <div className="ceremony-mini-steps" aria-label="Passkey Registration Steps">
        <div className={`ceremony-mini-step ${submitting ? 'active' : ''}`}>
          <span className="mini-step-num">1</span>
          <span>Start Setup</span>
        </div>
        <div className={`ceremony-mini-step ${submitting ? 'active' : ''}`}>
          <span className="mini-step-num">2</span>
          <span>Verify on Device</span>
        </div>
        <div className={`ceremony-mini-step ${localStatus?.type === 'success' ? 'completed' : ''}`}>
          <span className="mini-step-num">3</span>
          <span>Passkey Ready</span>
        </div>
      </div>

      {!webAuthnAvailable && (
        <div className="inline-alert inline-alert-error" role="alert">
          Passkeys are not available in this browser context. Open AegisKey over{' '}
          <code>localhost</code> or HTTPS in a supported browser.
        </div>
      )}

      {submitting && (
        <div className="device-prompt-callout" role="status" aria-live="polite">
          <div className="prompt-icon-pulse">
            <FingerprintIcon size={24} />
          </div>
          <div>
            <strong>Complete verification on your device</strong>
            <p>
              Follow your browser or device prompt (Windows Hello, Touch ID, Face ID, device PIN,
              or security key) to finish registering your passkey.
            </p>
          </div>
        </div>
      )}

      {localStatus && (
        <div
          className={`inline-alert ${
            localStatus.type === 'error' ? 'inline-alert-error' : 'inline-alert-success'
          }`}
          role="alert"
        >
          {localStatus.text}
        </div>
      )}

      <form onSubmit={handleEnrollPasskey} className="ceremony-form">
        <div className="form-grid-two">
          <div className="field-group">
            <label htmlFor="passkey-label-input" className="field-label">
              Device Name
            </label>
            <input
              id="passkey-label-input"
              type="text"
              className="field-input"
              placeholder="e.g., MacBook Touch ID, Windows Hello, YubiKey"
              value={credentialName}
              onChange={(e) => setCredentialName(e.target.value)}
              maxLength={120}
              disabled={submitting || !webAuthnAvailable}
            />
          </div>

          <div className="field-group">
            <label htmlFor="passkey-attachment-select" className="field-label">
              Device Type
            </label>
            <select
              id="passkey-attachment-select"
              className="field-input"
              value={attachment}
              onChange={(e) => setAttachment(e.target.value)}
              disabled={submitting || !webAuthnAvailable}
            >
              <option value="any">Any Device (Windows Hello, Chrome, Phone, or Security Key)</option>
              <option value="platform">This Device Only (Windows Hello / Touch ID / Face ID)</option>
              <option value="cross-platform">Security Key or Phone (USB / NFC / QR)</option>
            </select>
          </div>
        </div>

        <div className="ceremony-actions">
          <button
            type="submit"
            className="btn btn-primary"
            disabled={submitting || !webAuthnAvailable}
          >
            {submitting ? (
              <span className="btn-loading-text">
                <span className="spinner-dot" aria-hidden="true" />
                Waiting for Device Verification...
              </span>
            ) : (
              <>
                <FingerprintIcon size={18} />
                <span>Register a New Passkey</span>
              </>
            )}
          </button>

          <div className="ceremony-reassurance">
            <DeviceIcon size={16} />
            <span>Stays safely on your device</span>
            <ShieldCheckIcon size={16} />
          </div>
        </div>
      </form>
    </div>
  );
}
