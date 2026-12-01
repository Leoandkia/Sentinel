from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from sentinel.database.recovery import _integrity_ok, _restore_backup


class DatabaseRecoveryTests(unittest.TestCase):
    def test_restore_validates_backup_and_preserves_safety_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            live = root / "sentinel.sqlite3"
            backup = root / "backup.sqlite3"
            backup_directory = root / "backups"
            with closing(sqlite3.connect(live)) as db:
                db.execute("CREATE TABLE state (value TEXT)")
                db.execute("INSERT INTO state VALUES ('live')")
                db.commit()
            with closing(sqlite3.connect(backup)) as db:
                db.execute("CREATE TABLE state (value TEXT)")
                db.execute("INSERT INTO state VALUES ('restored')")
                db.commit()

            _restore_backup(live, backup, backup_directory)

            with closing(sqlite3.connect(live)) as db:
                self.assertEqual(db.execute("SELECT value FROM state").fetchone()[0], "restored")
            self.assertEqual(len(list(backup_directory.glob("pre-restore-*.sqlite3"))), 1)
            self.assertTrue(_integrity_ok(live))

    def test_invalid_backup_does_not_replace_live_database(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            live = root / "sentinel.sqlite3"
            backup = root / "invalid.sqlite3"
            with closing(sqlite3.connect(live)) as db:
                db.execute("CREATE TABLE state (value TEXT)")
                db.execute("INSERT INTO state VALUES ('preserve')")
                db.commit()
            backup.write_text("not a database", encoding="utf-8")

            with self.assertRaises(ValueError):
                _restore_backup(live, backup, root / "backups")

            with closing(sqlite3.connect(live)) as db:
                self.assertEqual(db.execute("SELECT value FROM state").fetchone()[0], "preserve")


if __name__ == "__main__":
    unittest.main()
