import React from 'react';
import {
  ShieldCheckIcon,
  FingerprintIcon,
  KeyIcon,
  GlobeLockIcon,
  UserIcon,
  AlertCircleIcon,
} from './Icons';

function getEventMeta(eventType) {
  switch (eventType) {
    case 'VAULT_PASSKEY_CREATED':
      return {
        label: 'Passkey Created',
        badgeClass: 'activity-badge-success',
        Icon: FingerprintIcon,
      };
    case 'VAULT_PASSKEY_USED':
      return {
        label: 'Passkey Used',
        badgeClass: 'activity-badge-success',
        Icon: FingerprintIcon,
      };
    case 'VAULT_PASSKEY_DELETED':
      return {
        label: 'Passkey Deleted',
        badgeClass: 'activity-badge-warning',
        Icon: KeyIcon,
      };
    case 'VAULT_UNLOCKED':
      return {
        label: 'Vault Unlocked',
        badgeClass: 'activity-badge-info',
        Icon: ShieldCheckIcon,
      };
    case 'DOMAIN_MISMATCH_BLOCKED':
      return {
        label: 'Blocked Domain Mismatch',
        badgeClass: 'activity-badge-danger',
        Icon: AlertCircleIcon,
      };
    case 'WEBSITE_PASSKEY_REGISTERED':
      return {
        label: 'Website Passkey Registered',
        badgeClass: 'activity-badge-success',
        Icon: FingerprintIcon,
      };
    case 'WEBSITE_PASSKEY_AUTHENTICATED':
      return {
        label: 'Website Passkey Used',
        badgeClass: 'activity-badge-success',
        Icon: FingerprintIcon,
      };
    case 'WEBSITE_PASSKEY_INITIATED':
      return {
        label: 'Website Passkey Pending',
        badgeClass: 'activity-badge-info',
        Icon: GlobeLockIcon,
      };
    case 'WEBSITE_PASSKEY_FAILED':
    case 'WEBSITE_PASSKEY_UNSUPPORTED':
      return {
        label: 'Website Passkey Notice',
        badgeClass: 'activity-badge-warning',
        Icon: AlertCircleIcon,
      };
    case 'VAULT_ENTRY_DELETED':
      return {
        label: 'Website Removed',
        badgeClass: 'activity-badge-warning',
        Icon: KeyIcon,
      };
    case 'LOGIN_FAILED':
      return {
        label: 'Login Failed',
        badgeClass: 'activity-badge-danger',
        Icon: AlertCircleIcon,
      };
    case 'VAULT_ENTRY_ADDED':
      return {
        label: 'Website Added',
        badgeClass: 'activity-badge-info',
        Icon: GlobeLockIcon,
      };
    case 'VAULT_ENTRY_UPDATED':
      return {
        label: 'Website Updated',
        badgeClass: 'activity-badge-info',
        Icon: GlobeLockIcon,
      };
    case 'LOGIN_SUCCESS':
      return {
        label: 'Dashboard Sign-In',
        badgeClass: 'activity-badge-neutral',
        Icon: UserIcon,
      };
    case 'USER_REGISTERED':
      return {
        label: 'Account Created',
        badgeClass: 'activity-badge-neutral',
        Icon: UserIcon,
      };
    default:
      return {
        label: (eventType || 'SECURITY_EVENT').replace(/_/g, ' '),
        badgeClass: 'activity-badge-neutral',
        Icon: UserIcon,
      };
  }
}

export default function SecurityActivitySection({ activities = [], loading = false }) {
  return (
    <section className="surface-panel" aria-label="Security Activity Log">
      <div className="panel-header">
        <div>
          <span className="eyebrow-tag">Account Activity</span>
          <h2 className="panel-title">Security Activity ({activities.length})</h2>
          <p className="panel-subtitle">
            Passkey creations, passkey logins, deletions, vault unlocks, and blocked domain attempts.
          </p>
        </div>
      </div>

      {loading ? (
        <p className="muted-copy">Loading security activity...</p>
      ) : activities.length === 0 ? (
        <div className="empty-state-box">
          <p>No security events recorded for this account yet.</p>
        </div>
      ) : (
        <ul className="activity-timeline-list">
          {activities.map((item) => {
            const { label, badgeClass, Icon } = getEventMeta(item.eventType);
            return (
              <li key={item.id} className="activity-timeline-item">
                <div className="activity-left">
                  <span className={`activity-icon-box ${badgeClass}`}>
                    <Icon size={17} />
                  </span>
                  <div>
                    <div className="activity-header-line">
                      <span className={`activity-type-pill ${badgeClass}`}>{label}</span>
                    </div>
                    <p className="activity-description">{item.description}</p>
                  </div>
                </div>
                <time className="activity-timestamp">
                  {item.createdAt ? new Date(item.createdAt).toLocaleString() : ''}
                </time>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
