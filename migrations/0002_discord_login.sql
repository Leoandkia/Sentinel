-- Accounts created through "Continue with Discord" have no password.
ALTER TABLE users ADD COLUMN discord_id BIGINT;
CREATE UNIQUE INDEX users_discord_id_idx ON users (discord_id) WHERE discord_id IS NOT NULL;
ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;

-- 'discord' rows are re-synced from the user's Discord permissions at each login.
ALTER TABLE user_guild_access
    ADD COLUMN source TEXT NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'discord'));
