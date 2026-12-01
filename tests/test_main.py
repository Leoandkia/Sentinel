from __future__ import annotations

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import main


class MainTests(unittest.IsolatedAsyncioTestCase):
    async def test_bot_is_closed_when_startup_raises(self) -> None:
        bot = SimpleNamespace(
            start=AsyncMock(side_effect=RuntimeError("startup failed")),
            close=AsyncMock(),
        )
        settings = SimpleNamespace(
            discord_token="test-token", database_path=Path("unused.sqlite3")
        )

        with (
            patch.object(main, "parse_args", return_value=SimpleNamespace(restore=None)),
            patch.object(main.Settings, "from_env", return_value=settings),
            patch.object(main, "Database", return_value=object()),
            patch.object(main, "SentinelBot", return_value=bot),
        ):
            with self.assertRaisesRegex(RuntimeError, "startup failed"):
                await main.run()

        bot.close.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
