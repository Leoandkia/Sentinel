from __future__ import annotations

import asyncio
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


def _create_backup(
    database_path: Path, backup_directory: Path, retention_days: int
) -> Path:
    if not database_path.is_file():
        raise FileNotFoundError(f"Database does not exist: {database_path}")
    backup_directory.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%dT%H%M%S%fZ")
    destination = backup_directory / f"sentinel-{stamp}-{uuid4().hex[:8]}.sqlite3"
    with closing(sqlite3.connect(database_path)) as source:
        with closing(sqlite3.connect(destination)) as target:
            source.backup(target)
            target.commit()
    cutoff = now.timestamp() - retention_days * 86400
    for existing in backup_directory.glob("sentinel-*.sqlite3"):
        if existing != destination and existing.stat().st_mtime < cutoff:
            existing.unlink()
    return destination


async def create_backup(
    database_path: Path, backup_directory: Path, retention_days: int = 30
) -> Path:
    if retention_days < 1:
        raise ValueError("retention_days must be at least one")
    return await asyncio.to_thread(
        _create_backup, database_path, backup_directory, retention_days
    )
