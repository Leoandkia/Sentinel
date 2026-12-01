from __future__ import annotations

import argparse
import asyncio
import logging
import os
from pathlib import Path

from dotenv import load_dotenv

from config import Settings
from sentinel.database.manager import Database
from sentinel.database.recovery import restore_backup
from sentinel.integrations.discord_bot import SentinelBot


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

    settings = Settings.from_env()
    database = Database(settings.database_path)
    bot = SentinelBot(settings, database)
    try:
        await bot.start(settings.discord_token)
    finally:
        await bot.close()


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
