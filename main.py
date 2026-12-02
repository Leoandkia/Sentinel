from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import os
from pathlib import Path

from dotenv import load_dotenv

from config import Settings
from sentinel.accounts.store import AccountStore
from sentinel.database.manager import Database
from sentinel.database.recovery import restore_backup
from sentinel.integrations.discord_bot import SentinelBot
from sentinel.staff.store import StaffStore, derive_pepper


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Sentinel Discord security monitor")
    parser.add_argument(
        "--restore",
        metavar="BACKUP_FILE",
        help="restore a validated SQLite backup (stop Sentinel before restoring)",
    )
    parser.add_argument(
        "--confirm-restore",
        action="store_true",
        help="required acknowledgement for the destructive --restore operation",
    )
    parser.add_argument(
        "--create-user",
        metavar="USERNAME",
        help="create a dashboard account (password from SENTINEL_NEW_PASSWORD or a prompt)",
    )
    parser.add_argument(
        "--admin", action="store_true", help="with --create-user: access to every server"
    )
    parser.add_argument(
        "--make-owner",
        metavar="USERNAME",
        help="designate an existing dashboard account as the staff-portal Owner",
    )
    parser.add_argument(
        "--grant-guild",
        type=int,
        action="append",
        default=[],
        metavar="GUILD_ID",
        help="with --create-user, or with --user: allow a user to manage this Discord server",
    )
    parser.add_argument(
        "--user", metavar="USERNAME", help="existing account for --grant-guild"
    )
    return parser.parse_args()


async def run() -> None:
    args = parse_args()
    if args.restore:
        if not args.confirm_restore:
            raise SystemExit("Restoring replaces the live database; add --confirm-restore to proceed.")
        load_dotenv()
        database_path = Path(os.getenv("DATABASE_PATH", "data/sentinel.sqlite3"))
        backup_directory = Path(os.getenv("BACKUP_DIRECTORY", "backups"))
        await restore_backup(database_path, Path(args.restore), backup_directory)
        print(f"Restored database from {args.restore}")
        return

    if getattr(args, "create_user", None) or getattr(args, "user", None) or getattr(args, "make_owner", None):
        await manage_accounts(args)
        return

    settings = Settings.from_env()
    database = Database(settings.database_path)
    accounts = None
    if getattr(settings, "dashboard_enabled", False):
        accounts = await AccountStore.connect(settings.database_url)
        await bootstrap_admin(accounts, settings)
        accounts.staff = StaffStore(accounts.pool, derive_pepper(settings))
        await bootstrap_owner(accounts, os.getenv("STAFF_OWNER_USERNAME", ""))
        reset_key = os.getenv("STAFF_OWNER_RESET_ID", "").strip()
        if reset_key:
            user = await accounts.staff.find_user(reset_key.split(":", 1)[0])
            if user and await accounts.staff.reset_owner_id(user["id"], reset_key):
                logging.getLogger(__name__).info("Owner Staff ID reset armed for %r", user["username"])
    bot = SentinelBot(settings, database, accounts)
    try:
        await bot.start(settings.discord_token)
    finally:
        await bot.close()
        if accounts is not None:
            await accounts.close()


async def bootstrap_admin(accounts: AccountStore, settings: Settings) -> None:
    """Create the first admin from DASHBOARD_USERNAME/PASSWORD if no users exist."""
    if await accounts.user_count() or not (
        settings.dashboard_username and settings.dashboard_password
    ):
        return
    await accounts.create_user(
        settings.dashboard_username, settings.dashboard_password, role="admin"
    )
    logging.getLogger(__name__).info(
        "Created initial admin account %r from environment", settings.dashboard_username
    )


async def bootstrap_owner(accounts: AccountStore, username: str) -> None:
    """Designate STAFF_OWNER_USERNAME as the portal Owner if the portal has no Owner yet."""
    username = username.strip()
    if not username:
        return
    staff = accounts.staff
    if await staff.pool.fetchval("SELECT 1 FROM staff_profiles WHERE position = 'owner'"):
        return
    user = await staff.find_user(username)
    if user is None:
        logging.getLogger(__name__).warning("STAFF_OWNER_USERNAME %r has no account yet", username)
        return
    await staff.ensure_owner(user["id"])
    logging.getLogger(__name__).info("Designated %r as staff-portal Owner", username)


async def manage_accounts(args: argparse.Namespace) -> None:
    load_dotenv()
    database_url = os.getenv("DATABASE_URL", "").strip()
    if not database_url:
        raise SystemExit("DATABASE_URL is required")
    accounts = await AccountStore.connect(database_url)
    try:
        if args.make_owner:
            staff = StaffStore(accounts.pool, derive_pepper(Settings.from_env()))
            user = await staff.find_user(args.make_owner)
            if user is None:
                raise SystemExit(f"No such user: {args.make_owner}")
            await staff.ensure_owner(user["id"])
            print(f"{user['username']} is now the Owner; they issue their own Staff ID on first portal visit.")
        elif args.create_user:
            password = os.getenv("SENTINEL_NEW_PASSWORD") or getpass.getpass("Password: ")
            user = await accounts.create_user(
                args.create_user,
                password,
                role="admin" if args.admin else "user",
                guild_ids=tuple(args.grant_guild),
            )
            print(f"Created {user.role} {user.username}")
        else:
            for guild_id in args.grant_guild:
                if not await accounts.grant_guild(args.user, guild_id):
                    raise SystemExit(f"No such user: {args.user}")
                print(f"Granted {args.user} access to {guild_id}")
    finally:
        await accounts.close()


def main() -> None:
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        logging.getLogger(__name__).info("Sentinel stopped")


if __name__ == "__main__":
    main()
