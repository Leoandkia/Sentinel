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

## Staff portal
- New `/portal` area: Staff Access ID gate (12-digit, per staff member, stored only as salted scrypt hash + keyed fingerprint), staff profiles, sessions, activity and access history.
- Ownership (Owner, Co-Owner, Assistant Owner) can generate, activate, suspend, revoke and replace Staff IDs; IDs never self-activate.
- Automatic security incidents: session suspension, temporary account lock, preserved logs, notifications (in-portal and Discord DM), review/confirm/false-positive/escalate/restore.
- Permit management with issuer-authority caps; the bot honours active `rule_bypass` permits (anti-spam, new-account timeout).
- Hash-chained, trigger-protected audit log. Migration `0004_staff_platform.sql`.
- Set `STAFF_OWNER_USERNAME` (or `BOT_OWNER_ID` with a linked Discord login, or `python main.py --make-owner USER`) to designate the first Owner.

## Administration: logging redesign

- Four private log destinations replace per-feature destinations; Bot updates
  remains separate. Alerts retain their configured fallback and legacy copies.
- Startup backs up SQLite before log migration. Existing log channels and
  messages are retained; staff can review and explicitly confirm deletion from
  Discord or the dashboard.
- Enable Message Content Intent for message edit/delete content. Missing
  ordinary log destinations are reported by the system check, not redirected.
