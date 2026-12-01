from __future__ import annotations

import logging
from pathlib import Path

import asyncpg

MIGRATIONS_DIRECTORY = Path(__file__).resolve().parents[2] / "migrations"
_LOCK_ID = 7_351_001
_log = logging.getLogger(__name__)


async def run_migrations(
    pool: asyncpg.Pool, directory: Path = MIGRATIONS_DIRECTORY
) -> list[str]:
    """Apply pending *.sql files in name order; returns the versions applied."""
    applied: list[str] = []
    async with pool.acquire() as connection:
        await connection.execute("SELECT pg_advisory_lock($1)", _LOCK_ID)
        try:
            await connection.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())"
            )
            done = {
                row["version"]
                for row in await connection.fetch("SELECT version FROM schema_migrations")
            }
            for path in sorted(directory.glob("*.sql")):
                if path.stem in done:
                    continue
                async with connection.transaction():
                    await connection.execute(path.read_text(encoding="utf-8"))
                    await connection.execute(
                        "INSERT INTO schema_migrations (version) VALUES ($1)", path.stem
                    )
                applied.append(path.stem)
                _log.info("Applied migration %s", path.stem)
        finally:
            await connection.execute("SELECT pg_advisory_unlock($1)", _LOCK_ID)
    return applied
