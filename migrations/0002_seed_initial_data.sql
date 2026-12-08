-- ============================================================================
-- AADHAAR LEAK AWARENESS CHECKER - Safe Initial Seed Data
-- Note: Admin accounts are NOT seeded here. Use scripts/provision-admin.mjs.
-- ============================================================================

-- 1. Seed Roles
INSERT OR IGNORE INTO admin_roles (id, name, description) VALUES
  (1, 'super_admin', 'Full system administration, user/role management, settings, and audit access'),
  (2, 'security_analyst', 'Review incidents, messages, audit logs, and publish security advisories'),
  (3, 'content_editor', 'Create and manage cybersecurity awareness articles');

-- 2. Seed Permissions
INSERT OR IGNORE INTO admin_permissions (id, code, description) VALUES
  (1, 'dashboard:view', 'View admin dashboard metrics and health status'),
  (2, 'articles:manage', 'Create, edit, publish, and delete awareness articles'),
  (3, 'messages:manage', 'View and update contact messages'),
  (4, 'incidents:manage', 'Review and triage privacy-safe incident reports'),
  (5, 'settings:manage', 'Update website settings and integration configuration'),
  (6, 'audit:view', 'Inspect audit logs and export privacy-safe reports'),
  (7, 'admins:manage', 'Create and manage administrator accounts and roles');

-- 3. Map Permissions to Roles
INSERT OR IGNORE INTO admin_role_permissions (role_id, permission_id) VALUES
  -- super_admin: all permissions
  (1, 1), (1, 2), (1, 3), (1, 4), (1, 5), (1, 6), (1, 7),
  -- security_analyst
  (2, 1), (2, 2), (2, 3), (2, 4), (2, 6),
  -- content_editor
  (3, 1), (3, 2);

-- 4. Seed Website Settings
INSERT OR IGNORE INTO website_settings (setting_key, setting_value, is_public, description) VALUES
  ('site_title', 'AADHAAR LEAK AWARENESS CHECKER', 1, 'Primary portal title'),
  ('brand_name', 'Cyber Security Analyst Vijay', 1, 'Brand signature'),
  ('brand_tagline', 'Think Like an Attacker. Defend Like a Guardian.', 1, 'Official brand tagline'),
  ('maintenance_mode', 'false', 1, 'Toggle public maintenance banner'),
  ('incident_reporting_enabled', 'true', 1, 'Allow privacy-safe incident report submissions'),
  ('contact_email', 'security@vijaycyberanalyst.pages.dev', 1, 'Public security advisory contact');

-- 5. Seed Authorized Integration Status (Explicitly disconnected by default)
INSERT OR IGNORE INTO integration_configs (
  integration_key,
  display_name,
  provider_name,
  is_connected,
  verification_mode,
  status_message
) VALUES (
  'authorized_breach_check',
  'Authorized Breach Verification Service',
  'None Connected',
  0,
  'awareness_only',
  'Direct breach verification is currently unavailable. You can use this portal to understand Aadhaar security risks and protective steps.'
);

-- 6. Seed Initial Educational Articles
INSERT OR IGNORE INTO articles (slug, title, category, summary, content_markdown, read_time_minutes, status, published_at) VALUES
  (
    'how-to-lock-aadhaar-biometrics-uidai',
    'How to Lock Your Aadhaar Biometrics via Official UIDAI Channels',
    'aadhaar-protection',
    'Step-by-step guidance on locking fingerprint and iris authentication through myAadhaar and mAadhaar to stop unauthorized AEPS withdrawals.',
    '## Why Biometric Locking Matters\n\nLocking your Aadhaar biometrics ensures that no entity can use your fingerprint or iris data for authentication without you explicitly unlocking it temporarily.\n\n### Steps via Official UIDAI Portal\n1. Visit the official **myAadhaar** portal (`https://myaadhaar.uidai.gov.in`).\n2. Log in using your Aadhaar number and registered mobile OTP directly on the official UIDAI domain.\n3. Select **Lock/Unlock Biometrics** and enable the lock.\n4. Use **Virtual ID (VID)** instead of sharing your 12-digit Aadhaar number whenever possible.',
    5,
    'published',
    strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
  ),
  (
    'masked-aadhaar-and-virtual-id-guide',
    'Masked Aadhaar & 16-Digit Virtual ID (VID): Your First Line of Defense',
    'aadhaar-protection',
    'Understand why sharing an unmasked Aadhaar photocopy increases identity theft risk and how Masked Aadhaar protects your 12-digit number.',
    '## Never Share Unmasked Aadhaar Copies Unnecessarily\n\nA Masked Aadhaar hides the first 8 digits of your Aadhaar number (`XXXX-XXXX-1234`) while remaining valid for identity verification where permitted.\n\n### Best Practices\n- Download Masked Aadhaar exclusively from `myaadhaar.uidai.gov.in`.\n- Generate a temporary **16-digit VID** for KYC checks.\n- Review your **Aadhaar Authentication History** monthly on UIDAI.',
    4,
    'published',
    strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
  ),
  (
    'common-aadhaar-aeps-and-phishing-scams',
    'Recognizing Fake Aadhaar Update Portals & AePS Fraud Tactics',
    'fraud-methods',
    'Learn how threat actors spoof government portals, harvest OTPs, and misuse cloned fingerprints—and how to verify authentic UIDAI domains.',
    '## Common Attack Vectors\n\n1. **Lookalike Phishing Domains:** Attackers send SMS/WhatsApp links claiming your Aadhaar will be suspended.\n2. **Fake KYC Calls:** Scammers impersonate bank or telecom staff asking for Aadhaar OTPs.\n3. **AePS Silicone Spoofing:** Fraudsters attempt unauthorized Aadhaar Enabled Payment System transactions if biometrics remain unlocked.\n\n### Defensive Checklist\n- Only trust `.gov.in` official UIDAI websites.\n- Never share OTPs with anyone over phone or chat.\n- Enable bank SMS alerts and lock biometrics.',
    6,
    'published',
    strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
  );
