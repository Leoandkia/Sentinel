from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlencode

import aiohttp

API = "https://discord.com/api/v10"
ADMINISTRATOR = 0x8
MANAGE_GUILD = 0x20


@dataclass(frozen=True)
class DiscordIdentity:
    id: int
    username: str
    # Servers where the user is the owner or has Administrator / Manage Server.
    managed_guild_ids: frozenset[int]


def authorize_url(client_id: str, redirect_uri: str, state: str) -> str:
    return "https://discord.com/oauth2/authorize?" + urlencode(
        {
            "client_id": client_id,
            "response_type": "code",
            "redirect_uri": redirect_uri,
            "scope": "identify guilds",
            "state": state,
            "prompt": "none",
        }
    )


def managed_guilds(guilds: list[dict]) -> frozenset[int]:
    return frozenset(
        int(guild["id"])
        for guild in guilds
        if guild.get("owner")
        or int(guild.get("permissions", 0)) & (ADMINISTRATOR | MANAGE_GUILD)
    )


async def fetch_identity(
    client_id: str, client_secret: str, redirect_uri: str, code: str
) -> DiscordIdentity:
    timeout = aiohttp.ClientTimeout(total=15)
    async with aiohttp.ClientSession(timeout=timeout) as http:
        async with http.post(
            f"{API}/oauth2/token",
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
            },
        ) as response:
            response.raise_for_status()
            token = (await response.json())["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        async with http.get(f"{API}/users/@me", headers=headers) as response:
            response.raise_for_status()
            me = await response.json()
        async with http.get(f"{API}/users/@me/guilds", headers=headers) as response:
            response.raise_for_status()
            guilds = await response.json()
    return DiscordIdentity(int(me["id"]), me.get("global_name") or me["username"], managed_guilds(guilds))
