import React from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';
import { AegisLogoIcon } from './Icons';

export default function Navbar() {
  const { user, logout, showNotification } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();

  const handleLogout = async () => {
    try {
      await logout();
      showNotification('success', 'Signed out securely.');
      navigate('/login');
    } catch (err) {
      showNotification('error', err.message || 'Logout failed.');
    }
  };

  const isActive = (path) => location.pathname === path;

  return (
    <header className="nav-header">
      <div className="nav-inner">
        <Link to="/" className="brand-link" aria-label="AegisKey Home">
          <span className="brand-emblem">
            <AegisLogoIcon size={26} />
          </span>
          <div className="brand-text-group">
            <span className="brand-name">AegisKey</span>
            <span className="brand-tag">Your Identity. Your Device. Your Security.</span>
          </div>
        </Link>

        <nav className="nav-center-links" aria-label="Primary Navigation">
          <Link to="/" className={`nav-item ${isActive('/') && !location.hash ? 'active' : ''}`}>
            Home
          </Link>
          <a href="/#security" className="nav-item">
            Security
          </a>
          <a href="/#how-it-works" className="nav-item">
            How It Works
          </a>
          {user && (
            <>
              <Link
                to="/dashboard"
                className={`nav-item ${isActive('/dashboard') ? 'active' : ''}`}
              >
                Overview
              </Link>
              <Link
                to="/passkeys"
                className={`nav-item ${isActive('/passkeys') ? 'active' : ''}`}
              >
                My AegisKey Passkeys
                <span className="nav-pill-count">{user.passkeyCount ?? 0}</span>
              </Link>
              <Link
                to="/websites"
                className={`nav-item ${isActive('/websites') ? 'active' : ''}`}
              >
                Website Vault
              </Link>
              <Link
                to="/security-activity"
                className={`nav-item ${isActive('/security-activity') ? 'active' : ''}`}
              >
                Security Activity
              </Link>
            </>
          )}
        </nav>

        <div className="nav-right-actions">
          {user ? (
            <div className="nav-user-cluster">
              <Link to="/profile" className="nav-user-chip" title={user.email}>
                <span className="nav-avatar-circle">
                  {(user.displayName || user.email || 'U').charAt(0).toUpperCase()}
                </span>
                <span className="nav-user-email">{user.displayName}</span>
              </Link>
              <button
                type="button"
                onClick={handleLogout}
                className="btn btn-ghost btn-sm"
              >
                Logout
              </button>
            </div>
          ) : (
            <div className="nav-auth-actions">
              <Link
                to="/login"
                className={`btn btn-ghost btn-sm ${isActive('/login') ? 'active' : ''}`}
              >
                Login
              </Link>
              <Link to="/register" className="btn btn-primary btn-sm">
                Get Started
              </Link>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
