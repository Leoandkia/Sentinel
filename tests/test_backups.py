from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from sentinel.database.backups import create_backup
from sentinel.database.recovery import _integrity_ok


class BackupTests(unittest.IsolatedAsyncioTestCase):
    async def test_backup_is_valid_and_old_managed_files_are_pruned(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            live = root / "sentinel.sqlite3"
            backup_directory = root / "backups"
            backup_directory.mkdir()
            old_backup = backup_directory / "sentinel-old.sqlite3"
            safety_copy = backup_directory / "pre-restore-old.sqlite3"
            with closing(sqlite3.connect(live)) as db:
                db.execute("CREATE TABLE state (value TEXT)")
                db.execute("INSERT INTO state VALUES ('ok')")
                db.commit()
            for path in (old_backup, safety_copy):
                path.write_bytes(b"old")
                os.utime(path, (1, 1))

            backup = await create_backup(live, backup_directory, retention_days=1)

            self.assertTrue(_integrity_ok(backup))
            self.assertFalse(old_backup.exists())
            self.assertTrue(safety_copy.exists())


if __name__ == "__main__":
    unittest.main()
