'use strict';
// AuthVault application configuration.
// NOTE(dev): move these to environment variables before production — do NOT ship secrets in source!
// staging flag: FLAG{misconfig_exposed_config}
module.exports = {
  JWT_SECRET: 'authvault-staging-signing-key-2026',
  PASSWORD_PEPPER: 'p3pp3r_v1_authvault',
  // leftover DB connection string from the old hosted build (kept for reference; not used by this box)
  DB_URL: 'postgres://authvault_app:S3rv3rSide!2025@db-internal.authvault.local:5432/authvault',
};
