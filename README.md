# Sentinel

Sentinel is a modular Discord security and moderation bot. It records Discord
audit-log and member activity, detects raid-like join bursts and suspicious
audit-action bursts, provides confirmation-based moderation commands, sends
security and activity cards to configurable channels, and offers a
password-protected operator dashboard for per-server protection and log configuration.

Sentinel automatically monitors security events and sends incident alerts.
Anti-spam can apply reversible timeouts and an individual kick under the
configured escalation policy. Suspicious human accounts younger than the
configured age threshold can receive a short, reversible timeout for review.
Sentinel does not automatically ban members, mass-kick members, or modify,
delete, or restore server configuration. Manual destructive moderation commands
require confirmation.

## Requirements

- Python 3.10 or later
- A Discord application and bot token
- The bot invited with the `bot` and `applications.commands` OAuth scopes
- Discord's **Server Members Intent** enabled for the application and allowed
  for the bot
- Discord's privileged **Message Content Intent** enabled for the application.
  Sentinel uses it for message edit and delete logs.

Use the least Discord permissions needed:

- View Channels
- Send Messages
- View Audit Log
- Moderate Members
- Kick Members
- Ban Members
- Manage Server
- Manage Messages
- Manage Roles
- Manage Channels
- Manage Nicknames
- Mute Members
- Deafen Members
- Move Members

Do not grant Administrator. The audit monitor will log a warning if View Audit
Log is missing. Components V2 log cards contain available actor/target IDs,
channel context, change details, and a Discord timestamp.
Member join and role activity monitoring depends on the privileged Server
Members Intent.

## Install and launch

From this directory:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Set the real bot token, dashboard credentials, and optional channel/staff IDs
in `.env`, then run:

```powershell
python main.py
```

Never commit `.env`. Sentinel refuses to start without `DISCORD_TOKEN`. Global
slash commands may take some time to appear after first synchronization.

## Configuration

See [.env.example](.env.example) for the complete variable list. Important
settings:

- `ALERT_CHANNEL_ID`: optional fallback destination for security alerts.
  Configure a channel separately for each server with
  `/sentinel-set-alert-channel`; if no usable channel is configured, alerts are
  logged to the application output.
- `/sentinel-logs set`, `/sentinel-logs show`, and `/sentinel-logs clear`
  configure four separate destinations: **mod-logs**, **security-logs**,
  **voice-logs**, and **audit-logs**. Ordinary logs have no fallback; the system
  check reports missing destinations. Alerts retain the server/global alert
  fallback and any pre-existing security-reports copy. **Bot updates** stays
  separate and requires an explicitly configured destination.
- `/sentinel-setup` previews and configures the four channels in a private
  `Logs` category. It creates missing channels, moves matching channels into
  the   category, names them for their destination, and synchronizes their permissions. Configure Sentinel staff
  first, then rerun setup when staff access changes. Discord administrators
  bypass channel permission restrictions. The command requires Manage Server
  and Sentinel requires Manage Channels; it asks for confirmation.
- Setup also runs for newly joined servers. On startup Sentinel makes a SQLite
  backup before migrating existing servers. Existing destinations and messages
  are retained. Legacy channels in an old Sentinel category are moved to
  `Sentinel Legacy Logs` without synchronizing their existing overwrites;
  other old destinations remain in place. `/sentinel-legacy-logs list`
  and the dashboard list their IDs; `/sentinel-legacy-logs delete` and the
  dashboard require a separate confirmation before deleting one channel and
  all its messages. Active destinations cannot be deleted this way.
- `/sentinel-set-log-channel` and `/sentinel-clear-log-channel` configure the
  audit destination. The bot needs View Channel and Send Messages there.
  Message edits and deletes include available message content; uncached content
  may be unavailable, and long content is truncated.
- `/sentinel-staff-add`, `/sentinel-staff-remove`,
  `/sentinel-staff-role-add`, and `/sentinel-staff-role-remove`: manage staff
  access per server from Discord; no staff IDs or role IDs need to be added to
  `.env`.

- `ANTI_RAID_JOIN_THRESHOLD` and `ANTI_RAID_WINDOW_SECONDS`: join-burst alert
  threshold.
- `ANTI_NUKE_ACTION_THRESHOLD` and `ANTI_NUKE_WINDOW_SECONDS`: threshold for
  repeated sensitive audit actions by one actor.
- `SPAM_PROTECTION_ENABLED`: enable automatic anti-spam enforcement (default
  `true`).
- `SPAM_MESSAGE_THRESHOLD` and `SPAM_MESSAGE_WINDOW_SECONDS`: rapid-message
  threshold (defaults: 6 messages in 5 seconds).
- `SPAM_MENTION_THRESHOLD` and `SPAM_MENTION_WINDOW_SECONDS`: unique user-mention
  threshold (defaults: 5 users in 10 seconds).
- `SPAM_MASS_MENTION_THRESHOLD` and `SPAM_MASS_MENTION_WINDOW_SECONDS`: severe
  mass-ping threshold (defaults: 10 distinct users in 5 seconds). `@everyone`
  and `@here` trigger the severe response immediately.
- `SPAM_STRIKE_RESET_DAYS`: inactivity period before timeout strike history
  resets (default: 30 days).
- `SPAM_KICK_WARNING_TIMEOUT_DAYS`: cumulative successful timeout duration
  before Sentinel warns that the next violation will result in a kick (default:
  7 days).
- `NEW_ACCOUNT_DAYS`: flag accounts younger than this age for review and, if
  enabled, apply a temporary timeout to human accounts.
- `SUSPICIOUS_ACCOUNT_TIMEOUT_ENABLED`: automatically apply a brief, reversible
  timeout to suspicious new human accounts (default `true`). Server owners,
  managers, designated staff, and bots are exempt.
- `SUSPICIOUS_ACCOUNT_TIMEOUT_MINUTES`: timeout duration for suspicious new
  human accounts (default 5 minutes).
- `DATABASE_PATH`, `BACKUP_DIRECTORY`, and `BACKUP_INTERVAL_HOURS`: local
  SQLite storage and scheduled backup settings. `BACKUP_RETENTION_DAYS`
  removes old Sentinel-generated backups; pre-restore safety copies are kept.

### Log routing

| Events | Destination |
| --- | --- |
| Bans, unbans, kicks, member prunes, staff role and nickname changes, timeouts, warnings, bulk deletes, AutoMod timeouts and Sentinel anti-spam strikes, warnings, timeouts and kicks | `mod-logs` |
| Raid/join-burst detection, suspicious-account review and timeouts, anti-nuke threshold and sensitive-action alerts, security incidents and intelligence join reports | `security-logs` |
| Voice joins, leaves, moves, disconnects, server mute/deafen and other voice-state changes | `voice-logs` |
| Message edits and single deletes, member joins/leaves, verification results and automatic role grants, channel/role/server changes, invites, webhooks, emoji/sticker changes, bot errors and all other audit events | `audit-logs` |
| Release announcements | Separate **Bot updates** channel |

Discord audit entries and gateway events can describe the same action and may
produce separate cards in the same category. Security alerts may additionally
use the configured alert fallback and pre-existing security-reports copy.

Test the automatic anti-spam thresholds in a private server before production.
Raid detection automatically records an incident and alerts staff without
restricting joiners. Anti-nuke detection records and alerts but does not
automatically alter permissions or server configuration. Suspicious new-account
timeouts apply only to human accounts below `NEW_ACCOUNT_DAYS`; server owners,
server managers, Sentinel staff, bots, and members with Moderate Members or
Manage Messages are exempt. Automatic timeouts require Moderate Members and a
role above the target. Other bots are acted on only for severe mass-pinging.
Timeout escalation is 5, 10, 15, 20, then 40, 80, 160 minutes,
doubling after 20 minutes and capped at Discord's 28-day maximum. At 7 cumulative
days of successful timeouts, Sentinel records and DMs a warning; a later
violation can trigger an individual kick. Severe mass-pinging (`@everyone`/`@here`
or 10 distinct user mentions in 5 seconds) triggers an individual kick. Sentinel
does not automatically ban on rejoin. Automatic timeouts and kicks require the
corresponding Discord permissions and a role above the target. If Discord rejects
an action, Sentinel alerts staff instead of claiming it succeeded.

## Runtime recovery and error logs

Sentinel logs application-command and gateway-event failures with tracebacks.
Its audit monitor, backup scheduler, system monitor, and optional dashboard
runner also have a last-resort supervisor: after a transient network timeout,
connection failure, HTTP 429/5xx response, or SQLite busy/locked error, the
affected task is restarted with an exponential delay capped at 60 seconds. The
application log records the task, exception type, and restart action. Unexpected
errors are logged but are not retried automatically, to avoid repeating unsafe
work or masking programming bugs. This recovery restarts a task; it does not
rewrite source code or guarantee that an underlying bug has been fixed. Review
application logs and update the code when a non-transient bug is reported.

On startup, Sentinel reads the newest release entry in [CHANGELOG.md](CHANGELOG.md) and
automatically posts it once per server to the configured `bot_updates` category
channel. It remembers the posted release per server, so reconnects and restarts
do not repost the same entry. Configure a community-visible text channel with
`/sentinel-logs set` and choose **Bot updates**; the channel must allow Sentinel
to view and send messages. No announcement is sent when this
category has no destination. The changelog entry is the source of the public
update text; add a new top-level `##` section for each release.

## Member verification and system checks

Use `/sentinel-verify setup` to publish a per-server verification panel in a
text channel, choose the role to grant, and select either a Verify button or a
basic multiplication challenge. `/sentinel-verify disable` turns off the
configured flow. Sentinel needs Manage Roles, and its highest role must be
above the verification role. It also needs View Channel and Send Messages in
the panel channel. The setup command requires Manage Server.
Verification only grants the chosen role; it does not change channel
permissions or remove roles from existing members. To restrict unverified
members, configure the server's channel permissions to deny `@everyone` access
and allow access to the verified role, while keeping the verification channel
available to new members. The math challenge is a basic speed bump, not reliable
bot detection.

Use `/sentinel-system-check` (Sentinel-designated staff only) to check database
integrity, background task/recovery status, Discord permissions, log and alert
destinations, protection settings, and verification configuration. The report
identifies problems but does not modify server or bot settings.

## Dashboard and credentials

The website's public home page is served at `/`; its **Open dashboard** button
opens the protected `/dashboard` page. The dashboard defaults to
`127.0.0.1:8080` and requires a login (`/login`, `/logout`). It shows host metrics,
connected servers, and recent incidents, and lets the
deployment operator enable or disable raid-burst alerts, anti-nuke burst
alerts, anti-spam, and suspicious new-account timeouts for each server. It also
configures alert, log category, and update channels. Changes are
stored in SQLite and take effect without restarting Sentinel. A setting that
has not been changed in the dashboard inherits its environment-configured
default.

Accounts are stored in PostgreSQL (`DATABASE_URL`) with scrypt password
hashes; raw passwords are never stored. Schema migrations in `migrations/` are
applied automatically at startup. Roles: `admin` can manage every server; `user`
can manage only the servers granted to them. On first start, if no users exist,
an admin is created from `DASHBOARD_USERNAME`/`DASHBOARD_PASSWORD`. With `DISCORD_CLIENT_SECRET` set, **Continue with Discord** signs users in with
Discord (scopes `identify guilds`; the token is not stored) and, at each login,
gives them access to the servers Sentinel is in where they are the owner or have
Administrator or Manage Server. `BOT_OWNER_ID` signs in as an admin. Register
`https://YOUR-DOMAIN/auth/discord/callback` as a redirect in the Discord developer portal.

Anyone can create an account at `/register`; self-registered accounts are
plain users with no servers until an admin grants them in `/admin/users`.
To connect Discord to an existing account, sign in and open **Account** in the
dashboard, then choose **Link Discord**. Discord-created passwordless accounts
can be consolidated into that account with their manual server grants; accounts
that already have passwords are never merged.
You can also manage accounts with:

    python main.py --create-user alice --grant-guild 123456789012345678
    python main.py --create-user root --admin
    python main.py --user alice --grant-guild 987654321098765432

(set `DATABASE_URL`; the password comes from `SENTINEL_NEW_PASSWORD` or a prompt).
Sessions use a random server-side token in an HttpOnly, Secure, SameSite=Lax
cookie expiring after 12 hours; settings forms require a per-session CSRF token
and a same-origin check. Serve the dashboard over HTTPS only.

Store tokens and passwords outside source control, restrict access to the
`.env`, database, and backup files, and rotate any credential that is exposed.
When deploying to Railway, the dashboard binds to Railway's `PORT` and
`0.0.0.0` by default if `DASHBOARD_PORT` and `DASHBOARD_HOST` are not set.
The dashboard requires `DATABASE_URL`; set it to `${{Postgres.DATABASE_URL}}`.

## Commands

- `/sentinel-status` — event counts and host metrics; designated staff only.
- `/sentinel-report` — recent incidents; designated staff only.
- `/sentinel-settings` — display current thresholds; Manage Server required.
- `/sentinel-set-alert-channel` — choose the server's alert destination; Manage
  Server required.
- `/sentinel-logs set|show|clear` — configure and inspect category-specific log
  and alert channels; Manage Server required.
- `/sentinel-setup` — preview and confirm automatic creation/reuse of Sentinel's
  security-log channels; Manage Server required, and Sentinel needs Manage
  Channels to create missing destinations.
- `/sentinel-set-log-channel` and `/sentinel-clear-log-channel` — configure or
  clear the audit log channel; Manage Server required.
- `/sentinel-staff-add` and `/sentinel-staff-remove` — manage local staff access;
  Manage Server required.
- `/sentinel-staff-role-add` and `/sentinel-staff-role-remove` — grant or revoke
  Sentinel staff access for everyone with a selected Discord role; Manage Server
  required.
- `/sentinel-backup` — create an immediate database backup; Manage Server
  required.
- `/sentinel-verify setup|disable` — configure or disable the server's member
  verification panel; Manage Server required.
- `/sentinel-system-check` — verify Sentinel runtime status and server
  configuration; Sentinel-designated staff only.
- `/sentinel-timeout` and `/sentinel-untimeout` — apply or remove a member
  timeout; Moderate Members required.
- `/sentinel-kick` — kick a member; Kick Members required.
- `/sentinel-ban` and `/sentinel-unban` — ban a member or unban by user ID; Ban
  Members required. Bans do not delete message history.
- `/sentinel-purge` — delete up to 100 recent messages in the current text
  channel; Manage Messages required.
- `/sentinel-mod` — a group of 25 additional moderation tools:
  - `warn`, `warnings`, `remove-warning`, and `clear-warnings` — persist and
    manage server-scoped warnings in Sentinel's SQLite database.
  - `user-info`, `ban-info`, and `list-bans` — inspect member details and bans.
  - `set-nickname` and `reset-nickname` — manage member nicknames.
  - `add-role`, `remove-role`, and `delete-role` — manage roles with hierarchy
    checks; role assignment and deletion show elevated permissions before the
    moderator confirms.
  - `set-slowmode`, `reset-slowmode`, `lock-channel`, `unlock-channel`,
    `set-channel-topic`, `create-text-channel`, and `delete-channel` — manage
    text channels. Channel deletion is confirmed and blocked for Sentinel's
    configured log/alert channels.
  - `voice-mute`, `voice-unmute`, `voice-deafen`, `voice-undeafen`,
    `voice-disconnect`, and `voice-move` — manage members currently in voice.
    Enable the Server Members Intent and grant the specific voice permissions
    needed for the actions you use.
- `/sentinel-sec` — 25 read-only security information commands for incidents,
  audit history, members and bots, risky roles and channels, protection
  thresholds, alert/log routing, backups, database health, and readiness checks.
  Subcommands: `overview`, `incidents`, `incident`, `audit`, `audit-user`,
  `audit-action`, `member`, `account-age`, `bots`, `bot-info`, `admins`,
  `staff-access`, `risky-roles`, `role`, `permission-changes`, `channels`,
  `channel`, `raid-config`, `antinuke-config`, `antispam-config`,
  `alert-routing`, `log-routing`, `backups`, `database-health`, and
  `readiness-check`. Reports are ephemeral and restricted to Sentinel-designated
  staff.

Sentinel cards and log messages use Discord's Components V2 layout, including
release announcements and interactive confirmation/verification panels. Kick,
ban, unban, timeout, and purge actions require confirmation from the moderator
who invoked the command. Additional destructive or state-changing commands in
`/sentinel-mod` also require confirmation. Targets above the moderator or bot
in role hierarchy are rejected.

Manage Server permission does not make an account a staff member for
read-only reports unless it is also on the configured/persisted staff list.

## Backups and recovery

Sentinel creates an initial SQLite-consistent backup when it starts, then
continues on the configured schedule, and supports manual backups through
`/sentinel-backup`. Recovery validates SQLite
integrity and creates a safety copy of the current database before replacing
it. Stop Sentinel before restoring:

```powershell
python main.py --restore backups\sentinel-YYYYMMDDTHHMMSSZ.sqlite3 --confirm-restore
```

Keep backups on storage with appropriate access controls, and periodically
test recovery using a copied database in a non-production environment. The
restore command replaces the configured live database and is intentionally
explicit.

## Development and tests

Run the unit tests with the standard library:

```powershell
python -m unittest discover -v
```

## Project layout

```text
main.py                         Application startup and recovery CLI
config.py                       Environment-backed settings
sentinel/security/              Authorization, raid, anti-nuke, threat checks
sentinel/monitoring/            Host/server snapshots and Discord alerts
sentinel/database/              SQLite storage, backups, integrity-checked restore
sentinel/administration/        Dashboard, staff access, incident summaries
sentinel/logging/               Audit, activity, and incident records
sentinel/integrations/          Discord bot and notification wiring
tests/                          Detector and recovery tests
```

## Current scope and operational limitations

- Audit entries are polled every `AUDIT_POLL_SECONDS`; a first run establishes
  a starting cursor rather than replaying old audit history. Audit forwarding
  therefore follows Discord's polling interval.
- Member join/leave metadata and available message edits and deletions are logged.
  Uncached messages cannot include their original content. Message-spam detection
  uses event and mention metadata. Audit-log gateway events are handled immediately,
  with periodic polling retained as a fallback.
- Raid and anti-nuke detectors alert staff but do not automatically roll back
  server configuration. Automatic moderation is limited to the anti-spam
  escalation policy described above.
- The dashboard and staff commands are single-instance/local deployment
  components. Use managed persistent storage for the SQLite database and
  backups; do not share the live SQLite database over a network filesystem.
- Validate the bot's permissions, intent configuration, thresholds, backup
  destination, and dashboard exposure in a private test server before
  production use.
