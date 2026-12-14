import React, { useEffect } from 'react';
import { useAuth } from '../hooks/useAuth';

export default function NotificationBanner() {
  const { notification, clearNotification } = useAuth();

  useEffect(() => {
    if (!notification) return undefined;
    const timer = setTimeout(() => {
      clearNotification();
    }, 6500);
    return () => clearTimeout(timer);
  }, [notification, clearNotification]);

  if (!notification) {
    return null;
  }

  return (
    <div
      className={`toast-banner toast-${notification.type}`}
      role="status"
      aria-live="polite"
    >
      <div className="toast-content">
        <span className="toast-badge">
          {notification.type === 'error' ? 'SECURITY ALERT' : 'VERIFIED'}
        </span>
        <span className="toast-message">{notification.message}</span>
      </div>
      <button
        type="button"
        className="toast-close"
        onClick={clearNotification}
        aria-label="Dismiss notification"
      >
        ×
      </button>
    </div>
  );
}
