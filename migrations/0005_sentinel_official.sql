-- Sentinel Official: a Discord-role-driven staff position that outranks every manual position.
ALTER TABLE staff_profiles DROP CONSTRAINT IF EXISTS staff_profiles_position_check;
ALTER TABLE staff_profiles ADD CONSTRAINT staff_profiles_position_check CHECK (position IN
    ('owner','sentinel_official','co_owner','assistant_owner','admin','moderator','helper'));
-- 'manual' profiles are managed in the portal; 'discord_role' profiles follow the Discord role
-- and are removed (restoring prior_position, if any) when the role or its approval is lost.
ALTER TABLE staff_profiles ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'manual'
    CHECK (source IN ('manual','discord_role'));
ALTER TABLE staff_profiles ADD COLUMN IF NOT EXISTS prior_position TEXT;
