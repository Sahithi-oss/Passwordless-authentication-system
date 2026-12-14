import React from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../hooks/useAuth';
import {
  AegisLogoIcon,
  FingerprintIcon,
  KeyIcon,
  ShieldCheckIcon,
  DeviceIcon,
  GlobeLockIcon,
  UserIcon,
} from '../components/Icons';

export default function LandingPage() {
  const { user } = useAuth();

  return (
    <div className="landing-wrapper">
      {/* HERO SECTION */}
      <section className="hero-section">
        <div className="page-container hero-grid">
          <div className="hero-copy">
            <div className="status-ribbon">
              <span className="status-dot" />
              <span>Your Identity. Your Device. Your Security.</span>
            </div>

            <h1 className="hero-heading">Your Security, Without Passwords.</h1>

            <p className="hero-lead">
              Experience secure and effortless authentication with passkeys built for your
              devices.
            </p>

            <div className="hero-cta-row">
              {user ? (
                <>
                  <Link to="/dashboard" className="btn btn-primary btn-lg">
                    Open Dashboard
                  </Link>
                  <a href="#how-it-works" className="btn btn-secondary btn-lg">
                    Explore How It Works
                  </a>
                </>
              ) : (
                <>
                  <Link to="/register" className="btn btn-primary btn-lg">
                    Get Started
                  </Link>
                  <a href="#how-it-works" className="btn btn-secondary btn-lg">
                    Explore How It Works
                  </a>
                </>
              )}
            </div>
          </div>

          {/* RIGHT SIDE: VISUAL AUTHENTICATION INTERFACE ILLUSTRATION */}
          <div className="hero-visual-stage" aria-label="Passkey Verification Interface Illustration">
            <div className="floating-pill floating-pill-top">
              <ShieldCheckIcon size={16} />
              <span>Passkey Verified</span>
            </div>

            <div className="floating-pill floating-pill-bottom">
              <GlobeLockIcon size={16} />
              <span>Phishing Resistant</span>
            </div>

            <div className="visual-verification-card">
              <div className="visual-card-header">
                <div className="visual-brand-row">
                  <AegisLogoIcon size={22} />
                  <span>AegisKey Passkey Verification</span>
                </div>
                <span className="visual-status-tag">Verified</span>
              </div>

              <div className="visual-fingerprint-well">
                <div className="fingerprint-ring fingerprint-ring-outer" />
                <div className="fingerprint-ring fingerprint-ring-inner" />
                <div className="fingerprint-core">
                  <FingerprintIcon size={44} />
                </div>
              </div>

              <div className="visual-card-caption">
                <strong>Biometric &amp; Device Verification</strong>
                <span>Approve sign-in instantly using your trusted device</span>
              </div>

              <div className="visual-device-card">
                <div className="visual-device-icon">
                  <DeviceIcon size={20} />
                </div>
                <div className="visual-device-info">
                  <strong>Trusted Device Sign-In</strong>
                  <span>Windows Hello &bull; Touch ID &bull; Security Key</span>
                </div>
                <span className="visual-key-badge">
                  <KeyIcon size={14} />
                  Passkey
                </span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* TRUST / FEATURE SECTION */}
      <section id="security" className="section-block">
        <div className="page-container">
          <div className="section-header-centered">
            <span className="eyebrow-tag">Modern Account Protection</span>
            <h2 className="section-title">Designed for Effortless Security</h2>
          </div>

          <div className="feature-cards-grid">
            <article className="feature-card">
              <div className="icon-feature-badge icon-badge-blue">
                <FingerprintIcon size={24} />
              </div>
              <h3>Passwordless Login</h3>
              <p>Sign in using your device or passkey.</p>
            </article>

            <article className="feature-card">
              <div className="icon-feature-badge icon-badge-indigo">
                <KeyIcon size={24} />
              </div>
              <h3>Device-Bound Security</h3>
              <p>Your passkeys stay safely protected on your own devices.</p>
            </article>

            <article className="feature-card">
              <div className="icon-feature-badge icon-badge-violet">
                <ShieldCheckIcon size={24} />
              </div>
              <h3>Phishing Resistance</h3>
              <p>Sign-in is automatically tied to the official website domain.</p>
            </article>
          </div>
        </div>
      </section>

      {/* HOW IT WORKS SECTION */}
      <section id="how-it-works" className="section-block section-tinted">
        <div className="page-container">
          <div className="section-header-centered">
            <span className="eyebrow-tag">Simple Three-Step Workflow</span>
            <h2 className="section-title">How AegisKey Works</h2>
          </div>

          <div className="steps-grid">
            <div className="step-card">
              <div className="step-card-top">
                <span className="step-number-pill">Step 01</span>
                <div className="step-icon-circle">
                  <UserIcon size={20} />
                </div>
              </div>
              <h3>Create your account.</h3>
              <p>
                Set up your AegisKey identity in seconds with your name and email address.
              </p>
            </div>

            <div className="step-card">
              <div className="step-card-top">
                <span className="step-number-pill">Step 02</span>
                <div className="step-icon-circle">
                  <FingerprintIcon size={20} />
                </div>
              </div>
              <h3>Register your passkey.</h3>
              <p>
                Link your device using Windows Hello, Touch ID, Face ID, or a security key.
              </p>
            </div>

            <div className="step-card">
              <div className="step-card-top">
                <span className="step-number-pill">Step 03</span>
                <div className="step-icon-circle">
                  <ShieldCheckIcon size={20} />
                </div>
              </div>
              <h3>Authenticate securely.</h3>
              <p>
                Sign in effortlessly with a single biometric or PIN confirmation.
              </p>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
