import React from 'react';

export function AegisLogoIcon({ size = 24 }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 28 28"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <path
        d="M14 2.5L4.5 6.75V13.5C4.5 19.85 8.55 25.65 14 27.5C19.45 25.65 23.5 19.85 23.5 13.5V6.75L14 2.5Z"
        fill="url(#aegis_shield_grad)"
      />
      <path
        d="M10.5 14.2L13 16.7L18 11.5"
        stroke="#FFFFFF"
        strokeWidth="2.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <defs>
        <linearGradient
          id="aegis_shield_grad"
          x1="4.5"
          y1="2.5"
          x2="23.5"
          y2="27.5"
          gradientUnits="userSpaceOnUse"
        >
          <stop stopColor="#3B82F6" />
          <stop offset="1" stopColor="#1D4ED8" />
        </linearGradient>
      </defs>
    </svg>
  );
}

/**
 * 3D-style Glowing Shield with Padlock & Orbital Ring matching the reference image
 */
export function ShieldLockIllustration({ size = 120, variant = 'light' }) {
  const idSuffix = variant === 'dark' ? 'dark' : 'light';
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 160 150"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={`shield_outer_${idSuffix}`} x1="35" y1="15" x2="125" y2="135" gradientUnits="userSpaceOnUse">
          <stop stopColor={variant === 'dark' ? '#3B82F6' : '#60A5FA'} />
          <stop offset="0.5" stopColor="#2563EB" />
          <stop offset="1" stopColor={variant === 'dark' ? '#1E3A8A' : '#4338CA'} />
        </linearGradient>
        <linearGradient id={`shield_inner_${idSuffix}`} x1="45" y1="25" x2="115" y2="125" gradientUnits="userSpaceOnUse">
          <stop stopColor={variant === 'dark' ? '#1E40AF' : '#3B82F6'} />
          <stop offset="1" stopColor={variant === 'dark' ? '#0F172A' : '#1D4ED8'} />
        </linearGradient>
        <linearGradient id={`orbit_ring_${idSuffix}`} x1="10" y1="95" x2="150" y2="75" gradientUnits="userSpaceOnUse">
          <stop stopColor="#93C5FD" stopOpacity="0.1" />
          <stop offset="0.5" stopColor="#60A5FA" stopOpacity="0.85" />
          <stop offset="1" stopColor="#DBEAFE" stopOpacity="0.95" />
        </linearGradient>
      </defs>

      {/* Ambient Glow */}
      <ellipse
        cx="80"
        cy="82"
        rx="58"
        ry="48"
        fill={variant === 'dark' ? '#1D4ED8' : '#3B82F6'}
        fillOpacity={variant === 'dark' ? '0.22' : '0.14'}
      />

      {/* Shield Outer Body */}
      <path
        d="M80 14L32 33V72C32 106.5 52.5 133.5 80 142C107.5 133.5 128 106.5 128 72V33L80 14Z"
        fill={`url(#shield_outer_${idSuffix})`}
      />

      {/* Shield Inner Bevel */}
      <path
        d="M80 22L40 38V72C40 101 57 124.5 80 132.5C103 124.5 120 101 120 72V38L80 22Z"
        fill={`url(#shield_inner_${idSuffix})`}
      />

      {/* Padlock Shackle */}
      <path
        d="M68 68V57C68 50.3726 73.3726 45 80 45C86.6274 45 92 50.3726 92 57V68"
        stroke="#DBEAFE"
        strokeWidth="5.5"
        strokeLinecap="round"
      />

      {/* Padlock Body */}
      <rect
        x="61"
        y="66"
        width="38"
        height="31"
        rx="7"
        fill="#DBEAFE"
        fillOpacity="0.92"
      />

      {/* Keyhole inside Padlock */}
      <circle cx="80" cy="79" r="3.5" fill="#1E3A8A" />
      <path d="M80 82.5V89" stroke="#1E3A8A" strokeWidth="3.2" strokeLinecap="round" />

      {/* Orbital Ring */}
      <ellipse
        cx="80"
        cy="95"
        rx="66"
        ry="18"
        transform="rotate(-8 80 95)"
        stroke={`url(#orbit_ring_${idSuffix})`}
        strokeWidth="2.5"
      />
      <circle cx="22" cy="101" r="3" fill="#93C5FD" />
      <circle cx="139" cy="83" r="2.5" fill="#DBEAFE" />
    </svg>
  );
}

/**
 * Brand Icons for Website Vault Cards (Google, GitHub, Microsoft, College Portal, Generic)
 */
export function WebsiteBrandLogo({ name = '', size = 38 }) {
  const lower = (name || '').toLowerCase();

  if (lower.includes('google') || lower.includes('gmail')) {
    return (
      <svg width={size} height={size} viewBox="0 0 40 40" fill="none" aria-hidden="true">
        <path
          d="M36.3 20.4c0-1.3-.1-2.5-.3-3.7H20v7h9.2c-.4 2.1-1.6 4-3.4 5.2v4.3h5.5c3.2-3 5-7.4 5-12.8z"
          fill="#4285F4"
        />
        <path
          d="M20 37c4.6 0 8.5-1.5 11.3-4.1l-5.5-4.3c-1.5 1-3.5 1.6-5.8 1.6-4.4 0-8.2-3-9.5-7H4.8v4.4C7.6 33.2 13.4 37 20 37z"
          fill="#34A853"
        />
        <path
          d="M10.5 23.2c-.3-1-.5-2.1-.5-3.2s.2-2.2.5-3.2v-4.4H4.8C3.6 14.8 3 17.3 3 20s.6 5.2 1.8 7.6l5.7-4.4z"
          fill="#FBBC05"
        />
        <path
          d="M20 9.8c2.5 0 4.7.9 6.5 2.5l4.9-4.9C28.4 4.7 24.6 3 20 3 13.4 3 7.6 6.8 4.8 12.4l5.7 4.4c1.3-4 5.1-7 9.5-7z"
          fill="#EA4335"
        />
      </svg>
    );
  }

  if (lower.includes('github')) {
    return (
      <svg width={size} height={size} viewBox="0 0 40 40" fill="none" aria-hidden="true">
        <path
          fillRule="evenodd"
          clipRule="evenodd"
          d="M20 4C11.16 4 4 11.16 4 20c0 7.08 4.58 13.08 10.94 15.19.8.15 1.1-.35 1.1-.77v-2.7c-4.45.97-5.39-2.14-5.39-2.14-.73-1.85-1.78-2.34-1.78-2.34-1.45-.99.11-.97.11-.97 1.6.11 2.45 1.65 2.45 1.65 1.43 2.44 3.74 1.74 4.65 1.33.14-1.03.56-1.74 1.01-2.14-3.55-.4-7.29-1.78-7.29-7.91 0-1.75.62-3.18 1.65-4.3-.17-.4-.72-2.03.16-4.24 0 0 1.34-.43 4.4 1.64 1.28-.35 2.64-.53 4-.54 1.36.01 2.72.19 4 .54 3.05-2.07 4.39-1.64 4.39-1.64.88 2.21.33 3.84.16 4.24 1.03 1.12 1.65 2.55 1.65 4.3 0 6.15-3.75 7.5-7.31 7.89.58.5 1.09 1.48 1.09 2.98v4.42c0 .43.29.93 1.11.77C31.42 33.07 36 27.07 36 20c0-8.84-7.16-16-16-16z"
          fill="#0F172A"
        />
      </svg>
    );
  }

  if (lower.includes('microsoft') || lower.includes('outlook') || lower.includes('office')) {
    return (
      <svg width={size} height={size} viewBox="0 0 40 40" fill="none" aria-hidden="true">
        <rect x="5" y="5" width="14" height="14" fill="#F25022" />
        <rect x="21" y="5" width="14" height="14" fill="#7FBA00" />
        <rect x="5" y="21" width="14" height="14" fill="#00A4EF" />
        <rect x="21" y="21" width="14" height="14" fill="#FFB900" />
      </svg>
    );
  }

  if (lower.includes('college') || lower.includes('university') || lower.includes('edu') || lower.includes('portal')) {
    return (
      <svg width={size} height={size} viewBox="0 0 40 40" fill="none" aria-hidden="true">
        <path d="M20 7L4 15L20 23L36 15L20 7Z" fill="#1E3A8A" />
        <path d="M10 19.5V27.5C10 30.5 14.5 33 20 33C25.5 33 30 30.5 30 27.5V19.5L20 24.5L10 19.5Z" fill="#2563EB" />
        <path d="M34 16.5V26.5" stroke="#1E3A8A" strokeWidth="2.4" strokeLinecap="round" />
      </svg>
    );
  }

  const initial = (name || 'W').charAt(0).toUpperCase();
  return (
    <div className="vault-mini-monogram" style={{ width: size, height: size }}>
      {initial}
    </div>
  );
}

export function HomeIcon({ size = 18, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="m3 9 9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />
      <polyline points="9 22 9 12 15 12 15 22" />
    </svg>
  );
}

export function SearchIcon({ size = 18, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <circle cx="11" cy="11" r="8" />
      <line x1="21" y1="21" x2="16.65" y2="16.65" />
    </svg>
  );
}

export function BellIcon({ size = 20, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" />
      <path d="M13.73 21a2 2 0 0 1-3.46 0" />
    </svg>
  );
}

export function AlertCircleIcon({ size = 22, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="10" />
      <line x1="12" y1="8" x2="12" y2="12" />
      <line x1="12" y1="16" x2="12.01" y2="16" />
    </svg>
  );
}

export function PlusCircleIcon({ size = 18, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <line x1="12" y1="5" x2="12" y2="19" />
      <line x1="5" y1="12" x2="19" y2="12" />
    </svg>
  );
}

export function EditPencilIcon({ size = 16, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z" />
    </svg>
  );
}

export function CheckIcon({ size = 16, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <polyline points="20 6 9 17 4 12" />
    </svg>
  );
}

export function FingerprintIcon({ size = 22, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.85"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M2 12C2 6.5 6.5 2 12 2a10 10 0 0 1 8 4" />
      <path d="M5 19.5C5.5 18 6 15 6 12c0-.7.12-1.37.34-2" />
      <path d="M17.29 21.02c.12-.6.43-2.3.5-3.02" />
      <path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4" />
      <path d="M8.65 22c.21-.66.45-1.32.57-2" />
      <path d="M14 13.12c0 2.38 0 6.38-1 8.88" />
      <path d="M2 16h.01" />
      <path d="M21.8 16c.2-2 .131-5.354 0-6" />
      <path d="M9 6.8a6 6 0 0 1 9 5.2c0 .47 0 1.17-.02 2" />
    </svg>
  );
}

export function KeyIcon({ size = 20, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <circle cx="7.5" cy="15.5" r="5.5" />
      <path d="m21 2-9.6 9.6" />
      <path d="m15.5 7.5 3 3L22 7l-3-3" />
    </svg>
  );
}

export function ShieldCheckIcon({ size = 20, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10" />
      <path d="m9 12 2 2 4-4" />
    </svg>
  );
}

export function DeviceIcon({ size = 20, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.85"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <rect width="16" height="12" x="4" y="3" rx="2" />
      <path d="M2 19h20" />
      <path d="M12 15v4" />
    </svg>
  );
}

export function GlobeLockIcon({ size = 20, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.85"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="10" />
      <path d="M2 12h20" />
      <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" />
    </svg>
  );
}

export function ActivityIcon({ size = 18, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.85"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <polyline points="22 12 18 12 15 21 9 3 6 12 2 12" />
    </svg>
  );
}

export function ExternalLinkIcon({ size = 15, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
      <polyline points="15 3 21 3 21 9" />
      <line x1="10" y1="14" x2="21" y2="3" />
    </svg>
  );
}

export function EyeIcon({ open = false, size = 18 }) {
  if (open) {
    return (
      <svg
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.85"
        strokeLinecap="round"
        strokeLinejoin="round"
        aria-hidden="true"
      >
        <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94" />
        <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19" />
        <line x1="1" y1="1" x2="23" y2="23" />
      </svg>
    );
  }
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.85"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
      <circle cx="12" cy="12" r="3" />
    </svg>
  );
}

export function UserIcon({ size = 18, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.85"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2" />
      <circle cx="12" cy="7" r="4" />
    </svg>
  );
}

export function OverviewGridIcon({ size = 18, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.85"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <rect width="7" height="7" x="3" y="3" rx="1.5" />
      <rect width="7" height="7" x="14" y="3" rx="1.5" />
      <rect width="7" height="7" x="14" y="14" rx="1.5" />
      <rect width="7" height="7" x="3" y="14" rx="1.5" />
    </svg>
  );
}

export function LogoutIcon({ size = 18, className = '' }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.85"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
      <polyline points="16 17 21 12 16 7" />
      <line x1="21" y1="12" x2="9" y2="12" />
    </svg>
  );
}
