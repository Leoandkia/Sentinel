from __future__ import annotations

import asyncio
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import os
from urllib.parse import quote
from uuid import uuid4


def _integrity_ok(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        database_uri = f"file:{quote(path.resolve().as_posix(), safe='/:')}?mode=ro"
        with closing(sqlite3.connect(database_uri, uri=True)) as db:
            result = db.execute("PRAGMA integrity_check").fetchone()
        return bool(result and result[0] == "ok")
    except sqlite3.Error:
        return False


def _restore_backup(database_path: Path, backup_path: Path, backup_directory: Path) -> None:
    if database_path.resolve() == backup_path.resolve():
        raise ValueError("The backup path must not be the live database path")
    if not _integrity_ok(backup_path):
        raise ValueError(f"Backup is missing or failed SQLite integrity_check: {backup_path}")
    database_path.parent.mkdir(parents=True, exist_ok=True)
    backup_directory.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    if database_path.exists():
        with closing(sqlite3.connect(database_path)) as live_db:
            live_db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        safety_backup = backup_directory / f"pre-restore-{stamp}-{uuid4().hex[:8]}.sqlite3"
        with closing(sqlite3.connect(database_path)) as source:
            with closing(sqlite3.connect(safety_backup)) as target:
                source.backup(target)
                target.commit()

    descriptor, temporary_name = tempfile.mkstemp(
        prefix="sentinel-restore-", suffix=".sqlite3", dir=database_path.parent
    )
    os.close(descriptor)
    temporary_path = Path(temporary_name)
    try:
        with closing(sqlite3.connect(backup_path)) as source:
            with closing(sqlite3.connect(temporary_path)) as target:
                source.backup(target)
                target.commit()
        if not _integrity_ok(temporary_path):
            raise ValueError("Restored database failed SQLite integrity_check")
        os.replace(temporary_path, database_path)
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{database_path}{suffix}")
            if sidecar.exists():
                sidecar.unlink()
    finally:
        if temporary_path.exists():
            temporary_path.unlink()


async def restore_backup(
    database_path: Path, backup_path: Path, backup_directory: Path
) -> None:
    await asyncio.to_thread(_restore_backup, database_path, backup_path, backup_directory)
