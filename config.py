from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


def _integer(name: str, default: int, minimum: int = 1) -> int:
    value = int(os.getenv(name, str(default)))
    if value < minimum:
        raise ValueError(f"{name} must be at least {minimum}")
    return value


def _optional_id(name: str) -> int | None:
    value = os.getenv(name, "").strip()
    return int(value) if value else None


def _boolean(name: str, default: bool) -> bool:
    value = os.getenv(name, str(default)).strip().lower()
    if value not in {"1", "true", "yes", "on", "0", "false", "no", "off"}:
        raise ValueError(f"{name} must be a boolean value")
    return value in {"1", "true", "yes", "on"}


def _discord_redirect_uri() -> str:
    explicit = os.getenv("DISCORD_REDIRECT_URI", "").strip()
    if explicit:
        return explicit
    domain = os.getenv("RAILWAY_PUBLIC_DOMAIN", "").strip()
    return f"https://{domain}/auth/discord/callback" if domain else ""


@dataclass(frozen=True)
class Settings:
    discord_token: str
    database_path: Path
    backup_directory: Path
    alert_channel_id: int | None
    dashboard_host: str
    dashboard_port: int
    dashboard_username: str
    dashboard_password: str
    database_url: str
    discord_client_id: str
    discord_client_secret: str
    discord_redirect_uri: str
    dashboard_enabled: bool
    alert_cooldown_seconds: int
    owner_user_id: int | None
    audit_poll_seconds: int
    anti_raid_join_threshold: int
    anti_raid_window_seconds: int
    new_account_days: int
    suspicious_account_timeout_enabled: bool
    suspicious_account_timeout_minutes: int
    anti_nuke_action_threshold: int
    anti_nuke_window_seconds: int
    spam_protection_enabled: bool
    spam_message_threshold: int
    spam_message_window_seconds: int
    spam_mention_threshold: int
    spam_mention_window_seconds: int
    spam_mass_mention_threshold: int
    spam_mass_mention_window_seconds: int
    spam_strike_reset_days: int
    spam_kick_warning_timeout_days: int
    backup_interval_hours: int
    backup_retention_days: int
    system_poll_seconds: int
    intel_enabled: bool = True
    intel_default_expiration_days: int = 365
    intel_report_rate_limit: int = 5
    intel_rate_window_seconds: int = 3600
    intel_retention_days: int = 730
    official_guild_id: int | None = None
    official_role_id: int | None = None
    official_role_name: str = "Sentinel Official"
    official_max: int = 5

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()
        token = os.getenv("DISCORD_TOKEN", "").strip()
        if not token:
            raise ValueError("DISCORD_TOKEN is required; set it in the environment or .env")

        dashboard_enabled = os.getenv("DASHBOARD_ENABLED", "true").strip().lower() in {
            "1", "true", "yes", "on"
        }
        # Optional bootstrap admin: created once when the users table is empty.
        dashboard_username = os.getenv("DASHBOARD_USERNAME", "").strip()
        dashboard_password = os.getenv("DASHBOARD_PASSWORD", "")
        database_url = os.getenv("DATABASE_URL", "").strip()
        if dashboard_enabled and not database_url:
            raise ValueError(
                "DATABASE_URL (PostgreSQL) is required for dashboard logins, or "
                "disable the dashboard with DASHBOARD_ENABLED=false"
            )
        if dashboard_password and (
            len(dashboard_password) < 12
            or dashboard_password.lower().startswith(("replace-", "change-me"))
        ):
            raise ValueError(
                "DASHBOARD_PASSWORD must be at least 12 characters and not an example value"
            )

        dashboard_port_variable = (
            "DASHBOARD_PORT" if "DASHBOARD_PORT" in os.environ else "PORT"
        )
        dashboard_host = os.getenv(
            "DASHBOARD_HOST",
            "0.0.0.0" if os.getenv("PORT") else "127.0.0.1",
        ).strip()

        return cls(
            discord_token=token,
            database_path=Path(os.getenv("DATABASE_PATH", "data/sentinel.sqlite3")),
            backup_directory=Path(os.getenv("BACKUP_DIRECTORY", "backups")),
            alert_channel_id=_optional_id("ALERT_CHANNEL_ID"),
            dashboard_host=dashboard_host,
            dashboard_port=_integer(dashboard_port_variable, 8080),
            dashboard_username=dashboard_username,
            dashboard_password=dashboard_password,
            database_url=database_url,
            discord_client_id=(
                os.getenv("DISCORD_CLIENT_ID") or os.getenv("CLIENT_ID", "")
            ).strip(),
            discord_client_secret=os.getenv("DISCORD_CLIENT_SECRET", "").strip(),
            discord_redirect_uri=_discord_redirect_uri(),
            dashboard_enabled=dashboard_enabled,
            alert_cooldown_seconds=_integer("ALERT_COOLDOWN_SECONDS", 10),
            owner_user_id=_optional_id("BOT_OWNER_ID"),
            audit_poll_seconds=_integer("AUDIT_POLL_SECONDS", 15),
            anti_raid_join_threshold=_integer("ANTI_RAID_JOIN_THRESHOLD", 8),
            anti_raid_window_seconds=_integer("ANTI_RAID_WINDOW_SECONDS", 30),
            new_account_days=_integer("NEW_ACCOUNT_DAYS", 7, minimum=0),
            suspicious_account_timeout_enabled=_boolean(
                "SUSPICIOUS_ACCOUNT_TIMEOUT_ENABLED", True
            ),
            suspicious_account_timeout_minutes=_integer(
                "SUSPICIOUS_ACCOUNT_TIMEOUT_MINUTES", 5
            ),
            anti_nuke_action_threshold=_integer("ANTI_NUKE_ACTION_THRESHOLD", 4),
            anti_nuke_window_seconds=_integer("ANTI_NUKE_WINDOW_SECONDS", 60),
            spam_protection_enabled=_boolean("SPAM_PROTECTION_ENABLED", True),
            spam_message_threshold=_integer("SPAM_MESSAGE_THRESHOLD", 6),
            spam_message_window_seconds=_integer("SPAM_MESSAGE_WINDOW_SECONDS", 5),
            spam_mention_threshold=_integer("SPAM_MENTION_THRESHOLD", 5),
            spam_mention_window_seconds=_integer("SPAM_MENTION_WINDOW_SECONDS", 10),
            spam_mass_mention_threshold=_integer("SPAM_MASS_MENTION_THRESHOLD", 10),
            spam_mass_mention_window_seconds=_integer(
                "SPAM_MASS_MENTION_WINDOW_SECONDS", 5
            ),
            spam_strike_reset_days=_integer("SPAM_STRIKE_RESET_DAYS", 30),
            spam_kick_warning_timeout_days=_integer(
                "SPAM_KICK_WARNING_TIMEOUT_DAYS", 7
            ),
            backup_interval_hours=_integer("BACKUP_INTERVAL_HOURS", 24),
            backup_retention_days=_integer("BACKUP_RETENTION_DAYS", 30),
            system_poll_seconds=_integer("SYSTEM_POLL_SECONDS", 60),
            intel_enabled=_boolean("INTEL_ENABLED", True),
            intel_default_expiration_days=_integer("INTEL_DEFAULT_EXPIRATION_DAYS", 365),
            intel_report_rate_limit=_integer("INTEL_REPORT_RATE_LIMIT", 5),
            intel_rate_window_seconds=_integer("INTEL_RATE_WINDOW_SECONDS", 3600),
            intel_retention_days=_integer("INTEL_RETENTION_DAYS", 730),
            official_guild_id=_optional_id("SENTINEL_OFFICIAL_GUILD_ID"),
            official_role_id=_optional_id("SENTINEL_OFFICIAL_ROLE_ID"),
            official_role_name=os.getenv("SENTINEL_OFFICIAL_ROLE_NAME", "").strip() or "Sentinel Official",
            official_max=_integer("SENTINEL_OFFICIAL_MAX", 5),
        )
