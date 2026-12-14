import React from 'react';
import { Routes, Route, Navigate, Link, useLocation } from 'react-router-dom';
import { useAuth } from './hooks/useAuth';
import Navbar from './components/Navbar';
import NotificationBanner from './components/NotificationBanner';
import LandingPage from './pages/LandingPage';
import RegisterPage from './pages/RegisterPage';
import LoginPage from './pages/LoginPage';
import DashboardPage from './pages/DashboardPage';
import ManagePasskeysPage from './pages/ManagePasskeysPage';
import { AegisLogoIcon } from './components/Icons';

function ProtectedRoute({ children }) {
  const { user, loadingSession } = useAuth();

  if (loadingSession) {
    return (
      <div className="page-container">
        <div className="surface-panel">
          <p className="muted-copy">Verifying authenticated session...</p>
        </div>
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" replace />;
  }

  return children;
}

const DASHBOARD_PATHS = new Set([
  '/dashboard',
  '/passkeys',
  '/websites',
  '/security-activity',
  '/profile',
]);

export default function App() {
  const location = useLocation();
  const isDashboardView = DASHBOARD_PATHS.has(location.pathname);

  return (
    <div className="app-shell">
      {!isDashboardView && <Navbar />}
      {!isDashboardView && <NotificationBanner />}
      <main className="main-content">
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route
            path="/dashboard"
            element={
              <ProtectedRoute>
                <DashboardPage initialSection="overview" />
              </ProtectedRoute>
            }
          />
          <Route
            path="/passkeys"
            element={
              <ProtectedRoute>
                <ManagePasskeysPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/websites"
            element={
              <ProtectedRoute>
                <DashboardPage initialSection="websites" />
              </ProtectedRoute>
            }
          />
          <Route
            path="/security-activity"
            element={
              <ProtectedRoute>
                <DashboardPage initialSection="activity" />
              </ProtectedRoute>
            }
          />
          <Route
            path="/profile"
            element={
              <ProtectedRoute>
                <DashboardPage initialSection="profile" />
              </ProtectedRoute>
            }
          />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
      {!isDashboardView && (
        <footer className="app-footer">
          <div className="footer-inner">
            <div className="footer-brand-col">
              <Link to="/" className="brand-link">
                <span className="brand-emblem">
                  <AegisLogoIcon size={22} />
                </span>
                <span className="brand-name">AegisKey</span>
              </Link>
              <p className="footer-tagline">Your Identity. Your Device. Your Security.</p>
            </div>

            <nav className="footer-nav-links" aria-label="Footer Navigation">
              <a href="/#how-it-works">About</a>
              <a href="/#security">Security</a>
              <a href="mailto:security@aegiskey.local">Contact</a>
              <a href="/#security">Privacy Policy</a>
            </nav>

            <div className="footer-copy">
              &copy; {new Date().getFullYear()} AegisKey. All rights reserved.
            </div>
          </div>
        </footer>
      )}
    </div>
  );
}
