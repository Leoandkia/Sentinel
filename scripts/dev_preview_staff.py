"""Preview the staff portal with seeded data: DATABASE_URL=... python -m scripts.dev_preview_staff
Accounts (password preview-password-123): admin (Owner), alice (Admin), bob (Moderator)."""
from __future__ import annotations

import asyncio
import os
import tempfile
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import uvicorn

from sentinel.accounts.store import AccountStore, UsernameTaken
from sentinel.administration.dashboard import create_dashboard_app
from sentinel.database.manager import Database
from sentinel.staff.store import StaffStore, now


class FakeBot:
    latency = 0.042

    def __init__(self, count: int, database: Database) -> None:
        names = ["Alpha Squad", "Byte Club", "Cosmic Cats", "Dev Den", "Echo Chamber", "Foxhole"][:count]
        self.database = database
        self.guilds = [SimpleNamespace(id=1000 + i, name=n, member_count=500 * (i + 1), channels=[0] * 12,
                                       roles=[0] * 6, text_channels=[], get_channel=lambda _i: None, icon=None)
                       for i, n in enumerate(names)]

    async def protection_enabled(self, guild_id, feature):
        return (await self.database.get_protection_overrides(guild_id)).get(feature, True)

    async def set_protection_enabled(self, guild_id, feature, enabled):
        await self.database.set_protection_enabled(guild_id, feature, enabled)


async def main() -> None:
    accounts = AccountStore.__new__(AccountStore)
    accounts = await AccountStore.connect(os.environ["DATABASE_URL"])
    for name in ("admin", "alice", "bob"):
        try:
            await accounts.create_user(name, "preview-password-123", "admin" if name == "admin" else "user")
        except UsernameTaken:
            pass
    staff = StaffStore(accounts.pool, b"preview")
    accounts.staff = staff
    owner = await staff.find_user("admin")
    if not await staff.get_profile(owner["id"]):
        await staff.ensure_owner(owner["id"])
        actor = staff.actor_from_profile(await staff.get_profile(owner["id"]))
        raw = await staff.generate_id(actor, owner["id"], False, "seed", None, initial_owner=True)
        print("OWNER STAFF ID:", raw, flush=True)
        for name, pos in (("alice", "admin"), ("bob", "moderator")):
            u = await staff.find_user(name)
            await staff.add_staff(actor, name, pos, "Moderation", None)
            idv = await staff.generate_id(actor, u["id"], False, "seed", None)
            await staff.set_id_status(actor, await staff.live_id_ref(u["id"]), "activate", "", None)
            print(name.upper(), "STAFF ID:", idv, flush=True)
        bob = await staff.find_user("bob")
        balice = staff.actor_from_profile(await staff.get_profile(bob["id"]))
        for i in range(20):
            await staff.record_activity(bob["id"], "commands.moderation:warn", "commands", "low", True, "", "10.0.0.5")
        await staff.evaluate_request(balice, "staff_ids.manage", "Generate Staff ID", "high", True, "10.0.0.5", "Mozilla/5.0", "abcd1234")
        await staff.create_permit(actor, bob["id"], "rule_bypass", "123456789012345678", ["anti_spam"], "Event night", now() + timedelta(days=5), None)
    database = Database(Path(tempfile.mkdtemp()) / "preview.sqlite3")
    await database.initialize()
    app = create_dashboard_app(FakeBot(6, database), database, SimpleNamespace(), accounts)
    await uvicorn.Server(uvicorn.Config(app, host="0.0.0.0", port=8080)).serve()


asyncio.run(main())
