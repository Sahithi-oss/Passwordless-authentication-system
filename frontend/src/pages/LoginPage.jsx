import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';
import { AegisLogoIcon, EyeIcon } from '../components/Icons';

export default function LoginPage() {
  const { loginWithPassword, showNotification } = useAuth();
  const navigate = useNavigate();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [loadingPassword, setLoadingPassword] = useState(false);

  const handlePasswordSignIn = async (e) => {
    e.preventDefault();
    setError('');

    if (!email.trim()) {
      setError('Email address is required for password login.');
      return;
    }
    if (!password) {
      setError('Password is required.');
      return;
    }

    setLoadingPassword(true);
    try {
      await loginWithPassword(email.trim(), password);
      showNotification('success', 'Signed in successfully.');
      navigate('/dashboard');
    } catch (err) {
      setError(err.message || 'Invalid email or password.');
    } finally {
      setLoadingPassword(false);
    }
  };

  return (
    <div className="auth-stage">
      <div className="auth-panel">
        <div className="auth-brand-top">
          <span className="brand-emblem">
            <AegisLogoIcon size={26} />
          </span>
          <span className="auth-brand-label">AegisKey</span>
        </div>

        <div className="auth-panel-header">
          <h1 className="auth-title">Welcome Back</h1>
          <p className="auth-subtitle">
            Sign in with your email and password to manage your AegisKey passkey vault.
          </p>
        </div>

        {error && (
          <div className="inline-alert inline-alert-error" role="alert">
            {error}
          </div>
        )}

        <form onSubmit={handlePasswordSignIn} className="auth-form" noValidate>
          <div className="field-group">
            <label htmlFor="login-email" className="field-label">
              Email Address
            </label>
            <input
              id="login-email"
              type="email"
              className="field-input"
              placeholder="name@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              disabled={loadingPassword}
            />
          </div>

          <div className="field-group">
            <label htmlFor="login-password" className="field-label">
              Password
            </label>
            <div className="password-input-wrapper">
              <input
                id="login-password"
                type={showPassword ? 'text' : 'password'}
                className="field-input field-input-with-toggle"
                placeholder="Enter your password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={loadingPassword}
              />
              <button
                type="button"
                className="password-toggle-btn"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
              >
                <EyeIcon open={showPassword} size={18} />
              </button>
            </div>
          </div>

          <button
            type="submit"
            className="btn btn-primary btn-block btn-lg"
            disabled={loadingPassword}
            aria-label="Sign in with Password"
          >
            {loadingPassword ? 'Signing In...' : 'Sign In'}
          </button>
        </form>

        <div className="auth-footer">
          <span>Don&apos;t have an account?</span>{' '}
          <Link to="/register" className="text-link">
            Create an account
          </Link>
        </div>
      </div>
    </div>
  );
}
