# Sentinel Update Log

## 2026-11-30 — Reliability, verification, and system health

### Added

- Automatic recovery for known transient background-task failures, with
  bounded retries and diagnostic logs.
- Per-server member verification using a button or a basic math challenge.
- A staff-only system check for database health, task status, permissions,
  logging destinations, and security settings.
- Automatic community release-note announcements sourced from this changelog.
- Converted bot cards, logs, release announcements, and interactive panels to
  Discord Components V2 layouts. Embed Links is no longer required for these
  messages.

### Notes

- Update announcements are sent once per server and release to the configured
  **Bot updates** channel. The channel must be explicitly configured and
  community-visible.
- The math challenge is a basic speed bump, not strong bot detection.

- Dashboard: replaced Basic Auth with PostgreSQL-backed login/logout, per-server access, secure session cookies and CSRF protection.
