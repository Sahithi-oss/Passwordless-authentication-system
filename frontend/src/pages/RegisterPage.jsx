import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';
import { AegisLogoIcon, EyeIcon } from '../components/Icons';

export default function RegisterPage() {
  const { registerAccount, showNotification } = useAuth();
  const navigate = useNavigate();

  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const validateForm = () => {
    if (!displayName.trim() || displayName.trim().length < 2) {
      return 'Full name must be at least 2 characters long.';
    }
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!email.trim() || !emailRegex.test(email.trim())) {
      return 'Please enter a valid email address.';
    }
    if (!password || password.length < 8) {
      return 'Password must be at least 8 characters long.';
    }
    if (password !== confirmPassword) {
      return 'Password and Confirm Password do not match.';
    }
    return null;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    const validationError = validateForm();
    if (validationError) {
      setError(validationError);
      return;
    }

    setSubmitting(true);
    try {
      await registerAccount({
        displayName: displayName.trim(),
        email: email.trim(),
        password,
        confirmPassword,
      });

      showNotification(
        'success',
        'Account created successfully. Welcome to your AegisKey dashboard.'
      );
      navigate('/dashboard');
    } catch (err) {
      setError(err.message || 'Account registration failed.');
    } finally {
      setSubmitting(false);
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
          <h1 className="auth-title">Create your account</h1>
          <p className="auth-subtitle">
            Your Identity. Your Device. Your Security.
          </p>
        </div>

        {error && (
          <div className="inline-alert inline-alert-error" role="alert">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="auth-form" noValidate>
          <div className="field-group">
            <label htmlFor="reg-fullname" className="field-label">
              Full Name
            </label>
            <input
              id="reg-fullname"
              type="text"
              className="field-input"
              placeholder="Ada Lovelace"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              required
              disabled={submitting}
            />
          </div>

          <div className="field-group">
            <label htmlFor="reg-email" className="field-label">
              Email Address
            </label>
            <input
              id="reg-email"
              type="email"
              className="field-input"
              placeholder="ada@university.edu"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
              disabled={submitting}
            />
          </div>

          <div className="field-group">
            <label htmlFor="reg-password" className="field-label">
              Password
            </label>
            <div className="password-input-wrapper">
              <input
                id="reg-password"
                type={showPassword ? 'text' : 'password'}
                className="field-input field-input-with-toggle"
                placeholder="Minimum 8 characters"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                disabled={submitting}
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

          <div className="field-group">
            <label htmlFor="reg-confirm-password" className="field-label">
              Confirm Password
            </label>
            <div className="password-input-wrapper">
              <input
                id="reg-confirm-password"
                type={showConfirmPassword ? 'text' : 'password'}
                className="field-input field-input-with-toggle"
                placeholder="Re-enter your password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
                disabled={submitting}
              />
              <button
                type="button"
                className="password-toggle-btn"
                onClick={() => setShowConfirmPassword((prev) => !prev)}
                aria-label={
                  showConfirmPassword ? 'Hide confirm password' : 'Show confirm password'
                }
              >
                <EyeIcon open={showConfirmPassword} size={18} />
              </button>
            </div>
          </div>

          <button
            type="submit"
            className="btn btn-primary btn-block btn-lg"
            disabled={submitting}
          >
            {submitting ? 'Creating Account...' : 'Create Account'}
          </button>
        </form>

        <div className="auth-footer">
          <span>Already have an account?</span>{' '}
          <Link to="/login" className="text-link">
            Sign in
          </Link>
        </div>
      </div>
    </div>
  );
}
