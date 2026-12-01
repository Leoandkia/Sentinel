from __future__ import annotations

import unittest
from pathlib import Path

from sentinel.updates import parse_latest_update, read_latest_update


class UpdateLogTests(unittest.TestCase):
    def test_parser_returns_only_latest_release_and_hashes_content(self) -> None:
        changelog = """# Sentinel Update Log

## 2026-11-30 — Latest update

### Added
- Public update delivery.

## 2026-10-01 — Older update

- Old feature.
"""

        update = parse_latest_update(changelog)

        if update is None:
            self.fail("Expected the latest release notes to be parsed")
        self.assertEqual(update.title, "2026-11-30 — Latest update")
        self.assertIn("Public update delivery.", update.body)
        self.assertNotIn("Old feature.", update.body)
        same_update = parse_latest_update(changelog)
        changed_update = parse_latest_update(
            changelog.replace("Public update", "Release note")
        )
        if same_update is None or changed_update is None:
            self.fail("Expected release notes to be parsed after content changes")
        self.assertEqual(
            update.release_id,
            same_update.release_id,
        )
        self.assertNotEqual(
            update.release_id,
            changed_update.release_id,
        )

    def test_parser_skips_missing_or_empty_latest_release(self) -> None:
        self.assertIsNone(parse_latest_update("# Changelog with no release"))
        self.assertIsNone(parse_latest_update("## 2026-11-30 — Empty release\n\n## Older"))

    def test_project_changelog_has_a_publishable_latest_release(self) -> None:
        changelog = Path(__file__).resolve().parents[1] / "CHANGELOG.md"

        update = read_latest_update(changelog)

        if update is None:
            self.fail("Expected CHANGELOG.md to contain a release entry")
        self.assertIn("Reliability", update.title)
        self.assertIn("Automatic community release-note announcements", update.body)


if __name__ == "__main__":
    unittest.main()
