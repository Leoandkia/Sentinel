"""Run the dashboard against fake servers for UI work.

    DATABASE_URL=postgresql://... python -m scripts.dev_preview [server_count]
Signs in with admin / preview-password-123 (created if missing).
"""
from __future__ import annotations

import asyncio
import os
import random
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import uvicorn

from sentinel.accounts.store import AccountStore, UsernameTaken
from sentinel.administration.dashboard import create_dashboard_app
from sentinel.database.manager import Database

NAMES = """Alpha Squad|Apex Legends Hub|Bluebird Café|Byte Club|Cosmic Cats|Crafty Corner|Delta Force|Dev Den|Éclair Lounge|Echo Chamber|
Foxhole|Frost Gaming|Galaxy Guild|Game Night|Hyperion|Hobby Haven|Iron Forge|Indie Devs|Jade Temple|Jam Session|Kitsune Café|Knights of Code|
Lunar Lounge|Lofi Study|Mellow Mushroom|Minecraft SMP|Nebula|Night Owls|Oasis|Overwatch LFG|Pixel Pals|Pulse|Quantum|Quiet Room|Rocket League|
Retro Arcade|Starlight|Study Buddies|Tabletop Tavern|Team Rocket|Umbra|Urban Legends|Valhalla|Vibe Check|Wolf Pack|Writers Block|Xenon|Yoga Yard|
Zen Garden|Zero Hour|2K Basketball|404 Not Found""".replace("\n", "").split("|")


class FakeBot:
    def __init__(self, count: int, database: Database) -> None:
        random.seed(1)
        self.database = database
        names = (NAMES * 3)[:count]
        self.guilds = [
            SimpleNamespace(
                id=1000 + i,
                name=name if i < len(NAMES) else f"{name} {i}",
                member_count=random.randint(20, 9000),
                channels=[0] * random.randint(8, 40),
                roles=[0] * random.randint(4, 30),
                text_channels=[],
                get_channel=lambda _id: None,
                icon=None,
            )
            for i, name in enumerate(names)
        ]

    async def protection_enabled(self, guild_id, feature):
        return (await self.database.get_protection_overrides(guild_id)).get(feature, True)

    async def set_protection_enabled(self, guild_id, feature, enabled):
        await self.database.set_protection_enabled(guild_id, feature, enabled)


async def main() -> None:
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    accounts = await AccountStore.connect(os.environ["DATABASE_URL"])
    try:
        await accounts.create_user("admin", "preview-password-123", "admin")
    except UsernameTaken:
        pass
    database = Database(Path(tempfile.mkdtemp()) / "preview.sqlite3")
    await database.initialize()
    app = create_dashboard_app(FakeBot(count, database), database,
        SimpleNamespace(
            discord_client_id="0",
            discord_client_secret="preview",
            discord_redirect_uri="https://example.invalid/auth/discord/callback",
            owner_user_id=None,
        ),
        accounts,
    )
    await uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=8080)).serve()


asyncio.run(main())
