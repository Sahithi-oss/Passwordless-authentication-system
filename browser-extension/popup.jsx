import React, { useEffect, useState } from 'react';

const STATUS_OPTIONS = [
  'User reported enabled',
  'User reported disabled',
  'Not configured',
  'Verification unavailable',
];

export default function ExtensionPopup() {
  const [loading, setLoading] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [user, setUser] = useState(null);
  const [hostname, setHostname] = useState('');
  const [isHttps, setIsHttps] = useState(true);
  const [matches, setMatches] = useState([]);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');

  const loadState = (forceRefresh = false) => {
    setLoading(true);
    setError('');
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
      setHostname(currentHost);
      setIsHttps(httpsFlag);

      chrome.runtime.sendMessage(
        {
          type: 'AEGIS_GET_POPUP_STATE',
          hostname: currentHost,
          forceRefresh,
        },
        (res) => {
          setLoading(false);
          if (!res || !res.ok) {
            setError(res?.error || 'Could not reach AegisKey server.');
            return;
          }
          setAuthenticated(Boolean(res.authenticated));
          setUser(res.user || null);
          setMatches(res.matches || []);
        }
      );
    });
  };

  useEffect(() => {
    loadState(false);
  }, []);

  const handleLogin = (e) => {
    e.preventDefault();
    setError('');
    chrome.runtime.sendMessage(
      {
        type: 'AEGIS_EXTENSION_LOGIN',
        email,
        password,
        hostname,
      },
      (res) => {
        if (!res || !res.ok) {
          setError(res?.error || 'Sign in failed.');
          return;
        }
        setPassword('');
        setAuthenticated(true);
        setUser(res.user);
        setMatches(res.matches || []);
      }
    );
  };

  const handleLogout = () => {
    chrome.runtime.sendMessage({ type: 'AEGIS_EXTENSION_LOGOUT' }, () => {
      setAuthenticated(false);
      setUser(null);
      setMatches([]);
    });
  };

  const handleStatusChange = (websiteId, nextStatus) => {
    chrome.runtime.sendMessage(
      {
        type: 'AEGIS_UPDATE_WEBSITE_STATUS',
        websiteId,
        passkeyStatus: nextStatus,
        hostname,
      },
      (res) => {
        if (res && res.ok) {
          setMatches(res.matches || []);
        }
      }
    );
  };

  const openUrl = (url) => {
    chrome.runtime.sendMessage({ type: 'AEGIS_OPEN_URL', url });
  };

  return (
    <div className="ext-shell">
      <header className="ext-header">
        <div className="ext-brand">
          <span className="ext-logo-badge">✓</span>
          <div>
            <span className="ext-brand-title">AegisKey</span>
            <span className="ext-brand-sub">Website Vault Companion</span>
          </div>
        </div>
        <div className="ext-header-actions">
          <button
            type="button"
            className="ext-icon-btn"
            onClick={() => loadState(true)}
          >
            Refresh
          </button>
          {authenticated && (
            <button
              type="button"
              className="ext-icon-btn"
              onClick={handleLogout}
            >
              Sign Out
            </button>
          )}
        </div>
      </header>

      {error && <div className="ext-alert ext-alert-error">{error}</div>}

      <section className="ext-card">
        <h2 className="ext-card-title">Current Website</h2>
        <div className="ext-site-row">
          <span className="ext-hostname">{hostname || 'Browser Tab'}</span>
          <span
            className={`ext-sec-pill ${
              isHttps ? 'ext-sec-https' : 'ext-sec-http'
            }`}
          >
            {isHttps ? 'HTTPS Secure' : 'HTTP / Local'}
          </span>
        </div>
      </section>

      {!authenticated ? (
        <section className="ext-card">
          <h2 className="ext-card-title">Sign In to AegisKey</h2>
          <form onSubmit={handleLogin} className="ext-form">
            <input
              type="email"
              className="ext-input"
              placeholder="Email address (e.g., student@crypto.edu)"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
            />
            <input
              type="password"
              className="ext-input"
              placeholder="Password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <button type="submit" className="ext-btn ext-btn-primary">
              Sign In
            </button>
            <button
              type="button"
              className="ext-btn"
              onClick={() => openUrl('http://localhost:5173/login')}
            >
              Sign in with Passkey in Web App
            </button>
          </form>
        </section>
      ) : (
        <section className="ext-card">
          <h2 className="ext-card-title">
            Matched Website Vault Accounts ({matches.length})
          </h2>
          {loading ? (
            <p>Checking Website Vault...</p>
          ) : matches.length === 0 ? (
            <div className="ext-alert ext-alert-info">
              No saved Website Vault record matches <strong>{hostname || 'this tab'}</strong>.
            </div>
          ) : (
            matches.map((item) => (
              <div key={item.id} className="ext-match-item">
                <div className="ext-kv-row">
                  <span className="ext-k">Website</span>
                  <span className="ext-v">{item.websiteName}</span>
                </div>
                <div className="ext-kv-row">
                  <span className="ext-k">Matched Account</span>
                  <span className="ext-v">{item.email}</span>
                </div>
                <div className="ext-kv-row">
                  <span className="ext-k">Passkey Status</span>
                  <select
                    className="ext-status-select"
                    value={item.passkeyStatus}
                    onChange={(e) => handleStatusChange(item.id, e.target.value)}
                  >
                    {STATUS_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="ext-btn-grid">
                  <button
                    type="button"
                    className="ext-btn ext-btn-primary"
                    onClick={() => openUrl('http://localhost:5173/websites')}
                  >
                    View Account
                  </button>
                  {item.securitySettingsUrl ? (
                    <button
                      type="button"
                      className="ext-btn"
                      onClick={() => openUrl(item.securitySettingsUrl)}
                    >
                      Manage Website
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="ext-btn"
                      onClick={() => openUrl(item.websiteUrl)}
                    >
                      Open Website
                    </button>
                  )}
                </div>
              </div>
            ))
          )}
        </section>
      )}

      <footer className="ext-footer">
        <span>{user ? `Signed in: ${user.email}` : 'Not signed in'}</span>
        <button
          type="button"
          className="ext-icon-btn"
          onClick={() => openUrl('http://localhost:5173/dashboard')}
        >
          Open Dashboard
        </button>
      </footer>
    </div>
  );
}
