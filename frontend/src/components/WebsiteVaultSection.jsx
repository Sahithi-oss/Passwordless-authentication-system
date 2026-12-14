import React, { useState } from 'react';
import { authApi } from '../services/api';
import { useAuth } from '../hooks/useAuth';
import { deriveDomainFromUrl, isValidDomainHostname } from '../utils/domainUtils';
import {
  ShieldCheckIcon,
  ExternalLinkIcon,
  KeyIcon,
  SearchIcon,
  WebsiteBrandLogo,
  FingerprintIcon,
} from './Icons';

const CATEGORIES = ['Social Media', 'Education', 'Work', 'Finance', 'Other'];

const CREDENTIAL_STATUSES = [
  'Not Registered',
  'Registration Pending',
  'Registered',
  'Authentication Available',
  'Integration Not Supported',
  'Registration Failed',
];

const QUICK_PRESETS = [
  {
    websiteName: 'Demo Relying Party',
    websiteUrl: 'http://localhost:8081',
    allowedDomain: 'localhost',
    category: 'Work',
    securitySettingsUrl: 'http://localhost:8081',
  },
  {
    websiteName: 'Gmail',
    websiteUrl: 'https://accounts.google.com',
    allowedDomain: 'google.com',
    category: 'Social Media',
    securitySettingsUrl: 'https://myaccount.google.com/signinoptions/passkeys',
  },
  {
    websiteName: 'GitHub',
    websiteUrl: 'https://github.com/login',
    allowedDomain: 'github.com',
    category: 'Work',
    securitySettingsUrl: 'https://github.com/settings/passkeys',
  },
  {
    websiteName: 'Instagram',
    websiteUrl: 'https://www.instagram.com/accounts/login/',
    allowedDomain: 'instagram.com',
    category: 'Social Media',
    securitySettingsUrl: 'https://accountscenter.instagram.com/password_and_security/passkeys',
  },
  {
    websiteName: 'Microsoft',
    websiteUrl: 'https://account.microsoft.com',
    allowedDomain: 'microsoft.com',
    category: 'Work',
    securitySettingsUrl: 'https://account.live.com/proofs/manage',
  },
];

function resolveDisplayCredentialStatus(site) {
  if (site.credentialStatus) {
    return site.credentialStatus;
  }
  return 'Not Registered';
}

function getCredentialBadgeClass(status) {
  const s = (status || '').toLowerCase();
  if (s === 'registered' || s === 'authentication available') {
    return 'vault-status-enabled';
  }
  if (s === 'registration pending') {
    return 'vault-status-unsure';
  }
  return 'vault-status-disabled';
}

function buildDefaultInstructions(siteName, securitySettingsUrl) {
  const label = siteName || 'this website';
  if (securitySettingsUrl) {
    return [
      `Click "Create Passkey" on ${label} to start passkey setup (status moves to Registration Pending).`,
      `Open the official ${label} passkey settings page and complete your device prompt (Windows Hello, Touch ID, Face ID, or security key).`,
      `With the AegisKey extension signed in, AegisKey saves your passkey for ${label} automatically.`,
      `Status updates to "Registered" once setup completes — and updates Last Used when you sign in on ${label}.`,
    ];
  }
  return [
    `${label} does not have a known passkey setup page yet.`,
    `AegisKey only creates passkeys on websites that support them.`,
    `If ${label} supports passkeys, edit this entry to add its Passkey Settings URL.`,
  ];
}

export default function WebsiteVaultSection({ websites = [], loading = false, onChanged }) {
  const { user, showNotification } = useAuth();

  // Add / Edit Form State
  const [editingId, setEditingId] = useState(null);
  const [websiteName, setWebsiteName] = useState('');
  const [websiteUrl, setWebsiteUrl] = useState('');
  const [allowedDomain, setAllowedDomain] = useState('');
  const [domainManuallyEdited, setDomainManuallyEdited] = useState(false);
  const [email, setEmail] = useState(user?.email || '');
  const [category, setCategory] = useState('Social Media');
  const [securitySettingsUrl, setSecuritySettingsUrl] = useState('');
  const [formError, setFormError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  // Active website-specific passkey registration workflow state (stays inside dashboard)
  const [activeCeremonySite, setActiveCeremonySite] = useState(null);
  const [initiatingId, setInitiatingId] = useState(null);

  // Search & Filter State
  const [vaultSearch, setVaultSearch] = useState('');
  const [filterCategory, setFilterCategory] = useState('ALL');
  const [filterStatus, setFilterStatus] = useState('ALL');

  // Card Actions State
  const [expandedGuideId, setExpandedGuideId] = useState(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState(null);
  const [deletingId, setDeletingId] = useState(null);

  const resetForm = () => {
    setEditingId(null);
    setWebsiteName('');
    setWebsiteUrl('');
    setAllowedDomain('');
    setDomainManuallyEdited(false);
    setEmail(user?.email || '');
    setCategory('Social Media');
    setSecuritySettingsUrl('');
    setFormError('');
  };

  const handleSelectPreset = (preset) => {
    setEditingId(null);
    setWebsiteName(preset.websiteName);
    setWebsiteUrl(preset.websiteUrl);
    setAllowedDomain(preset.allowedDomain || deriveDomainFromUrl(preset.websiteUrl));
    setDomainManuallyEdited(false);
    if (!email) {
      setEmail(user?.email || '');
    }
    setCategory(preset.category);
    setSecuritySettingsUrl(preset.securitySettingsUrl || '');
    setFormError('');
  };

  const handleStartEdit = (entry) => {
    setEditingId(entry.id);
    setWebsiteName(entry.websiteName);
    setWebsiteUrl(entry.websiteUrl);
    setAllowedDomain(entry.allowedDomain || deriveDomainFromUrl(entry.websiteUrl));
    setDomainManuallyEdited(Boolean(entry.allowedDomain));
    setEmail(entry.email);
    setCategory(entry.category);
    setSecuritySettingsUrl(entry.securitySettingsUrl || '');
    setFormError('');
  };

  const handleWebsiteUrlChange = (nextUrl) => {
    setWebsiteUrl(nextUrl);
    if (!domainManuallyEdited) {
      const derived = deriveDomainFromUrl(nextUrl);
      setAllowedDomain(derived);
    }
  };

  const validateWebsiteForm = () => {
    if (!websiteName.trim()) {
      return 'Website Name is required.';
    }
    if (!websiteUrl.trim()) {
      return 'Website URL is required.';
    }
    const derivedDomain = deriveDomainFromUrl(websiteUrl);
    if (!derivedDomain) {
      return 'Website URL must be a valid http(s) URL with a valid hostname (e.g., https://webauthn.io).';
    }
    const effectiveDomain = allowedDomain.trim() || derivedDomain;
    if (!isValidDomainHostname(effectiveDomain)) {
      return 'Website Domain must look like a valid hostname (e.g., webauthn.io, example.com, or localhost).';
    }
    if (!email.trim()) {
      return 'Account Email or Username is required.';
    }
    return null;
  };

  const buildPayload = () => {
    const derivedDomain = deriveDomainFromUrl(websiteUrl);
    const rawDomain = allowedDomain.trim() || derivedDomain;
    const normalizedDomain = rawDomain
      .toLowerCase()
      .replace(/^\.+|\.+$/g, '')
      .replace(/^www\.(?=.+)/, '');
    return {
      websiteName: websiteName.trim(),
      websiteUrl: websiteUrl.trim(),
      allowedDomain: normalizedDomain || undefined,
      email: email.trim(),
      category,
      passkeyStatus: 'Not configured',
      securitySettingsUrl: securitySettingsUrl.trim() || undefined,
    };
  };

  const handleSubmit = async (e, initiatePasskeyAfterSave = false) => {
    if (e) e.preventDefault();
    setFormError('');

    const validationErr = validateWebsiteForm();
    if (validationErr) {
      setFormError(validationErr);
      return;
    }

    setSubmitting(true);
    const payload = buildPayload();

    try {
      let savedEntry;
      if (editingId) {
        savedEntry = await authApi.updateWebsite(editingId, payload);
        showNotification('success', `Updated ${payload.websiteName} in your Website Vault.`);
      } else {
        savedEntry = await authApi.createWebsite(payload);
        showNotification(
          'success',
          `Added ${payload.websiteName} (${savedEntry.credentialStatus || 'Not Registered'}).`
        );
      }

      resetForm();

      if (initiatePasskeyAfterSave && savedEntry?.id && authApi.initiateWebsitePasskey) {
        const initiated = await authApi.initiateWebsitePasskey(savedEntry.id);
        setActiveCeremonySite(initiated);
        if (initiated.credentialStatus === 'Registration Pending') {
          const targetUrl = initiated.securitySettingsUrl || initiated.websiteUrl;
          if (targetUrl) {
            window.open(targetUrl, '_blank', 'noopener,noreferrer');
          }
          showNotification(
            'success',
            `Registration Pending for ${initiated.websiteName}. Click the site's own Register passkey button, then approve in AegisKey.`
          );
        } else {
          showNotification(
            'error',
            `${initiated.websiteName}: ${initiated.failureReason || 'Integration Not Supported.'}`
          );
        }
      }

      if (onChanged) {
        await onChanged();
      }
    } catch (err) {
      setFormError(err.message || 'Could not save Website Vault entry.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleInitiateWebsitePasskey = async (site) => {
    if (!authApi.initiateWebsitePasskey) return;
    setInitiatingId(site.id);
    try {
      const updated = await authApi.initiateWebsitePasskey(site.id);
      setActiveCeremonySite(updated);
      if (updated.credentialStatus === 'Registration Pending') {
        const targetUrl = updated.securitySettingsUrl || updated.websiteUrl;
        if (targetUrl) {
          window.open(targetUrl, '_blank', 'noopener,noreferrer');
        }
        showNotification(
          'success',
          `Registration Pending for ${updated.websiteName}. Click the site's own Register passkey button, then approve in AegisKey.`
        );
      } else {
        showNotification(
          'error',
          `${updated.websiteName}: ${updated.failureReason || 'Integration Not Supported.'}`
        );
      }
      if (onChanged) {
        await onChanged();
      }
    } catch (err) {
      showNotification('error', err.message || 'Could not initiate website passkey workflow.');
    } finally {
      setInitiatingId(null);
    }
  };

  const handleConfirmDelete = async (id, name) => {
    setDeletingId(id);
    try {
      await authApi.deleteWebsite(id);
      setConfirmDeleteId(null);
      if (editingId === id) {
        resetForm();
      }
      if (activeCeremonySite?.id === id) {
        setActiveCeremonySite(null);
      }
      showNotification('success', `Removed ${name} and its credential record from your Website Vault.`);
      if (onChanged) {
        await onChanged();
      }
    } catch (err) {
      showNotification('error', err.message || 'Failed to delete Website Vault entry.');
    } finally {
      setDeletingId(null);
    }
  };

  const displayedWebsites = websites.filter((site) => {
    const credStatus = resolveDisplayCredentialStatus(site);
    const matchesCategory = filterCategory === 'ALL' || site.category === filterCategory;
    const matchesStatus = filterStatus === 'ALL' || credStatus === filterStatus;
    const q = vaultSearch.trim().toLowerCase();
    const matchesQuery =
      !q ||
      (site.websiteName || '').toLowerCase().includes(q) ||
      (site.websiteUrl || '').toLowerCase().includes(q) ||
      (site.allowedDomain || '').toLowerCase().includes(q) ||
      (site.email || '').toLowerCase().includes(q) ||
      (site.category || '').toLowerCase().includes(q) ||
      credStatus.toLowerCase().includes(q);
    return matchesCategory && matchesStatus && matchesQuery;
  });

  return (
    <div className="vault-section-wrapper">
      <div className="vault-boundary-banner">
        <div className="icon-feature-badge icon-badge-blue">
          <ShieldCheckIcon size={20} />
        </div>
        <div>
          <strong>Website Passkey Directory</strong>
          <p>
            Organize your saved websites and track their passkey status in one place. Click{' '}
            <strong>Create Website Passkey</strong> on a supported site to begin setup — AegisKey
            updates the status to <strong>Registered</strong> once setup finishes and tracks when
            you last signed in.
          </p>
        </div>
      </div>

      {/* IN-DASHBOARD TRACKED REGISTRATION PANEL */}
      {activeCeremonySite && (
        <section
          className="surface-panel mt-lg"
          aria-label="Website Passkey Registration Workflow"
          style={{ borderLeft: '4px solid #2563eb' }}
        >
          <div className="panel-header">
            <div>
              <span className="eyebrow-tag">Passkey Setup</span>
              <h3 className="panel-title">
                {activeCeremonySite.websiteName} ({activeCeremonySite.email})
              </h3>
            </div>
            <span
              className={`vault-status-pill ${getCredentialBadgeClass(
                activeCeremonySite.credentialStatus
              )}`}
            >
              {activeCeremonySite.credentialStatus}
            </span>
          </div>

          {activeCeremonySite.credentialStatus === 'Registration Pending' ? (
            <div>
              <p className="panel-subtitle" style={{ marginBottom: '12px' }}>
                <strong>Click the site&apos;s own Register passkey button, then approve in AegisKey.</strong>
              </p>
              <div className="vault-form-btn-group">
                {(activeCeremonySite.securitySettingsUrl || activeCeremonySite.websiteUrl) && (
                  <a
                    href={activeCeremonySite.securitySettingsUrl || activeCeremonySite.websiteUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="btn btn-primary btn-sm"
                  >
                    <KeyIcon size={15} />
                    <span>Open {activeCeremonySite.websiteName} Registration Page</span>
                    <ExternalLinkIcon size={14} />
                  </a>
                )}
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setActiveCeremonySite(null)}
                >
                  Dismiss Panel
                </button>
              </div>
            </div>
          ) : (
            <div>
              <p className="panel-subtitle" style={{ marginBottom: '10px' }}>
                {activeCeremonySite.failureReason ||
                  'This website does not support passkey registration yet.'}
              </p>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setActiveCeremonySite(null)}
              >
                Close
              </button>
            </div>
          )}
        </section>
      )}

      {/* ADD / EDIT WEBSITE FORM */}
      <section
        className="surface-panel mt-lg"
        aria-label={editingId ? 'Edit Website Form' : 'Add Website Form'}
      >
        <div className="panel-header">
          <div>
            <span className="eyebrow-tag">
              {editingId ? 'Update Website' : 'New Website'}
            </span>
            <h2 className="panel-title">
              {editingId ? 'Edit Website Entry' : 'Add Website to Vault'}
            </h2>
          </div>

          {!editingId && (
            <div className="preset-chips-row" aria-label="Quick Fill Examples">
              <span className="preset-label">Quick fill:</span>
              {QUICK_PRESETS.map((preset) => (
                <button
                  key={preset.websiteName}
                  type="button"
                  className="preset-chip-btn"
                  onClick={() => handleSelectPreset(preset)}
                >
                  {preset.websiteName}
                </button>
              ))}
            </div>
          )}
        </div>

        {formError && (
          <div className="inline-alert inline-alert-error" role="alert">
            {formError}
          </div>
        )}

        <form onSubmit={(e) => handleSubmit(e, false)} className="ceremony-form" noValidate>
          <div className="form-grid-three">
            <div className="field-group">
              <label htmlFor="vault-website-name" className="field-label">
                Website Name
              </label>
              <input
                id="vault-website-name"
                type="text"
                className="field-input"
                placeholder="e.g., Gmail, Instagram, Facebook, GitHub"
                value={websiteName}
                onChange={(e) => setWebsiteName(e.target.value)}
                disabled={submitting}
                required
              />
            </div>

            <div className="field-group">
              <label htmlFor="vault-website-url" className="field-label">
                Website URL
              </label>
              <input
                id="vault-website-url"
                type="url"
                className="field-input"
                placeholder="https://accounts.google.com"
                value={websiteUrl}
                onChange={(e) => handleWebsiteUrlChange(e.target.value)}
                disabled={submitting}
                required
              />
            </div>

            <div className="field-group">
              <label htmlFor="vault-allowed-domain" className="field-label">
                Website Domain
              </label>
              <input
                id="vault-allowed-domain"
                type="text"
                className="field-input"
                placeholder="e.g., google.com, instagram.com, github.com"
                value={allowedDomain}
                onChange={(e) => {
                  setAllowedDomain(e.target.value);
                  setDomainManuallyEdited(Boolean(e.target.value.trim()));
                }}
                disabled={submitting}
              />
            </div>
          </div>

          <div className="form-grid-three">
            <div className="field-group">
              <label htmlFor="vault-website-email" className="field-label">
                Account Email / Username
              </label>
              <input
                id="vault-website-email"
                type="text"
                className="field-input"
                placeholder="user@gmail.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                disabled={submitting}
                required
              />
            </div>

            <div className="field-group">
              <label htmlFor="vault-category" className="field-label">
                Category
              </label>
              <select
                id="vault-category"
                className="field-input"
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                disabled={submitting}
              >
                {CATEGORIES.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            </div>

            <div className="field-group">
              <label htmlFor="vault-settings-url" className="field-label">
                Passkey Settings Page (Optional)
              </label>
              <input
                id="vault-settings-url"
                type="url"
                className="field-input"
                placeholder="Auto-filled for Gmail, GitHub, Instagram..."
                value={securitySettingsUrl}
                onChange={(e) => setSecuritySettingsUrl(e.target.value)}
                disabled={submitting}
              />
            </div>
          </div>

          <div className="ceremony-actions">
            <div className="vault-form-btn-group">
              {!editingId && (
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={submitting}
                  onClick={() => handleSubmit(null, true)}
                >
                  <FingerprintIcon size={16} />
                  <span>{submitting ? 'Initiating...' : 'Create Website Passkey'}</span>
                </button>
              )}

              <button
                type="submit"
                className={editingId ? 'btn btn-primary' : 'btn btn-secondary'}
                disabled={submitting}
              >
                {submitting
                  ? 'Saving...'
                  : editingId
                  ? 'Save Website Changes'
                  : '+ Add Website'}
              </button>

              {editingId && (
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={resetForm}
                  disabled={submitting}
                >
                  Cancel Edit
                </button>
              )}
            </div>
          </div>
        </form>
      </section>

      {/* SAVED WEBSITES GRID WITH SEARCH & FILTERS */}
      <section className="surface-panel mt-lg" aria-label="Website Vault Cards">
        <div className="panel-header">
          <div>
            <span className="eyebrow-tag">Saved Sites</span>
            <h2 className="panel-title">
              Website Vault ({displayedWebsites.length} of {websites.length})
            </h2>
          </div>

          <div className="vault-filter-bar">
            <div className="vault-search-field">
              <SearchIcon size={15} className="vault-search-icon" />
              <input
                type="search"
                className="field-input vault-filter-input"
                placeholder="Search websites, domain, or email..."
                value={vaultSearch}
                onChange={(e) => setVaultSearch(e.target.value)}
                aria-label="Filter websites by keyword"
              />
            </div>

            <select
              className="field-input vault-filter-select"
              value={filterCategory}
              onChange={(e) => setFilterCategory(e.target.value)}
              aria-label="Filter by category"
            >
              <option value="ALL">All Categories</option>
              {CATEGORIES.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>

            <select
              className="field-input vault-filter-select"
              value={filterStatus}
              onChange={(e) => setFilterStatus(e.target.value)}
              aria-label="Filter by credential status"
            >
              <option value="ALL">All Credential Statuses</option>
              {CREDENTIAL_STATUSES.map((st) => (
                <option key={st} value={st}>
                  {st}
                </option>
              ))}
            </select>
          </div>
        </div>

        {loading ? (
          <p className="muted-copy">Loading website credential records...</p>
        ) : displayedWebsites.length === 0 ? (
          <div className="empty-state-box">
            <p>
              {websites.length === 0
                ? 'No websites saved in your vault yet. Add Gmail, Instagram, Facebook, GitHub, or Microsoft above and click Create Website Passkey.'
                : 'No websites match the current search or filter criteria.'}
            </p>
          </div>
        ) : (
          <div className="vault-cards-grid">
            {displayedWebsites.map((site) => {
              const isConfirming = confirmDeleteId === site.id;
              const isGuideOpen = expandedGuideId === site.id;
              const credStatus = resolveDisplayCredentialStatus(site);
              const isRegistered =
                credStatus === 'Registered' || credStatus === 'Authentication Available';
              const instructions =
                Array.isArray(site.setupInstructions) && site.setupInstructions.length > 0
                  ? site.setupInstructions
                  : buildDefaultInstructions(site.websiteName, site.securitySettingsUrl);

              return (
                <article key={site.id} className="vault-site-card">
                  <div className="vault-card-top">
                    <div className="vault-site-identity">
                      <WebsiteBrandLogo name={site.websiteName} size={38} />
                      <div>
                        <h3 className="vault-site-title">{site.websiteName}</h3>
                        <a
                          href={site.websiteUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="vault-site-url"
                        >
                          {site.websiteUrl}
                        </a>
                      </div>
                    </div>

                    <span
                      className={`vault-status-pill ${getCredentialBadgeClass(credStatus)}`}
                      title="Website-specific passkey credential status"
                    >
                      {credStatus}
                    </span>
                  </div>

                  <dl className="vault-card-details">
                    <div className="vault-detail-row">
                      <dt>Account</dt>
                      <dd>
                        <code>{site.email}</code>
                      </dd>
                    </div>
                    {site.allowedDomain && (
                      <div className="vault-detail-row">
                        <dt>Website Domain</dt>
                        <dd>
                          <code>{site.allowedDomain}</code>
                        </dd>
                      </div>
                    )}
                    <div className="vault-detail-row">
                      <dt>Category</dt>
                      <dd>
                        <span className="vault-category-tag">{site.category}</span>
                      </dd>
                    </div>
                    <div className="vault-detail-row">
                      <dt>Credential Reference</dt>
                      <dd>
                        {site.credentialIdRef ? (
                          <code title={site.credentialIdRef}>
                            {site.credentialIdRef.length > 22
                              ? `${site.credentialIdRef.slice(0, 12)}…${site.credentialIdRef.slice(-6)}`
                              : site.credentialIdRef}
                          </code>
                        ) : (
                          <span className="muted-copy">None yet</span>
                        )}
                      </dd>
                    </div>
                    {site.rpId && (
                      <div className="vault-detail-row">
                        <dt>Verified Domain</dt>
                        <dd>
                          <code>{site.rpId}</code>
                        </dd>
                      </div>
                    )}
                    {site.createdAt && (
                      <div className="vault-detail-row">
                        <dt>Created Date</dt>
                        <dd className="vault-timestamp-text">
                          {new Date(site.createdAt).toLocaleDateString()}
                        </dd>
                      </div>
                    )}
                    {site.updatedAt && (
                      <div className="vault-detail-row">
                        <dt>Updated Date</dt>
                        <dd className="vault-timestamp-text">
                          {new Date(site.updatedAt).toLocaleString()}
                        </dd>
                      </div>
                    )}
                    <div className="vault-detail-row">
                      <dt>Last Used Date</dt>
                      <dd className="vault-timestamp-text">
                        {site.lastUsedAt
                          ? new Date(site.lastUsedAt).toLocaleString()
                          : 'Never used'}
                      </dd>
                    </div>
                  </dl>

                  {site.failureReason && (
                    <div className="inline-alert inline-alert-error" style={{ marginTop: '8px' }}>
                      {site.failureReason}
                    </div>
                  )}

                  {isGuideOpen && (
                    <div className="vault-setup-guide-box">
                      <strong>How website-specific passkeys work for {site.websiteName}:</strong>
                      <ol className="vault-setup-steps">
                        {instructions.map((step, idx) => (
                          <li key={idx}>{step}</li>
                        ))}
                      </ol>
                    </div>
                  )}

                  <div className="vault-card-actions">
                    <div className="vault-external-links">
                      {!isRegistered && (
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={initiatingId === site.id}
                          onClick={() => handleInitiateWebsitePasskey(site)}
                        >
                          <FingerprintIcon size={14} />
                          <span>
                            {initiatingId === site.id
                              ? 'Starting...'
                              : credStatus === 'Registration Pending'
                              ? 'Resume Passkey Setup'
                              : 'Create Passkey'}
                          </span>
                        </button>
                      )}

                      <a
                        href={site.websiteUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="btn btn-secondary btn-sm"
                      >
                        <span>Visit Website</span>
                        <ExternalLinkIcon size={14} />
                      </a>

                      {site.securitySettingsUrl && (
                        <a
                          href={site.securitySettingsUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="btn btn-ghost btn-sm vault-security-link"
                        >
                          <KeyIcon size={14} />
                          <span>Passkey Settings</span>
                        </a>
                      )}

                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() => setExpandedGuideId(isGuideOpen ? null : site.id)}
                      >
                        {isGuideOpen ? 'Hide Guide' : 'Manage'}
                      </button>
                    </div>

                    <div className="vault-manage-btns">
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() => handleStartEdit(site)}
                      >
                        Edit
                      </button>

                      {isConfirming ? (
                        <>
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            onClick={() => handleConfirmDelete(site.id, site.websiteName)}
                            disabled={deletingId === site.id}
                          >
                            {deletingId === site.id ? 'Deleting...' : 'Confirm Delete'}
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => setConfirmDeleteId(null)}
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-danger-outline btn-sm"
                          onClick={() => setConfirmDeleteId(site.id)}
                        >
                          Delete
                        </button>
                      )}
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
