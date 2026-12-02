-- Staff portal: profiles, access IDs, sessions, incidents, permits, immutable audit log.

CREATE TABLE staff_profiles (
    user_id             BIGINT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    position            TEXT NOT NULL CHECK (position IN
        ('owner','co_owner','assistant_owner','admin','moderator','helper')),
    department          TEXT NOT NULL DEFAULT 'General',
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','locked','disabled')),
    locked_until        TIMESTAMPTZ,
    lock_reason         TEXT,
    extra_permissions   TEXT[] NOT NULL DEFAULT '{}',
    denied_permissions  TEXT[] NOT NULL DEFAULT '{}',
    needs_initial_id    BOOLEAN NOT NULL DEFAULT FALSE,
    created_by          BIGINT REFERENCES users (id) ON DELETE SET NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Only a salted scrypt hash and a keyed fingerprint of each ID are stored; last4 is for masked display.
CREATE TABLE staff_ids (
    id              BIGSERIAL PRIMARY KEY,
    user_id         BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    id_hash         TEXT NOT NULL,
    id_fingerprint  TEXT NOT NULL UNIQUE,
    last4           TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','suspended','revoked')),
    created_by      BIGINT REFERENCES users (id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    activated_by    BIGINT REFERENCES users (id) ON DELETE SET NULL,
    activated_at    TIMESTAMPTZ,
    changed_by      BIGINT REFERENCES users (id) ON DELETE SET NULL,
    changed_at      TIMESTAMPTZ,
    status_reason   TEXT,
    replaced_by     BIGINT REFERENCES staff_ids (id) ON DELETE SET NULL,
    last_used_at    TIMESTAMPTZ
);
CREATE UNIQUE INDEX staff_ids_one_live_per_user ON staff_ids (user_id)
    WHERE status IN ('pending','active','suspended');

CREATE TABLE staff_sessions (
    token_hash   TEXT PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    staff_id_ref BIGINT REFERENCES staff_ids (id) ON DELETE SET NULL,
    ip           TEXT,
    user_agent   TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    status       TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','revoked','ended')),
    end_reason   TEXT
);
CREATE INDEX staff_sessions_user_idx ON staff_sessions (user_id);

CREATE TABLE staff_access_log (
    id           BIGSERIAL PRIMARY KEY,
    user_id      BIGINT REFERENCES users (id) ON DELETE SET NULL,
    staff_id_ref BIGINT REFERENCES staff_ids (id) ON DELETE SET NULL,
    event        TEXT NOT NULL,
    detail       TEXT,
    ip           TEXT,
    user_agent   TEXT,
    at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX staff_access_log_user_idx ON staff_access_log (user_id, at DESC);
CREATE INDEX staff_access_log_ip_idx ON staff_access_log (ip, at DESC);

CREATE TABLE staff_activity (
    id        BIGSERIAL PRIMARY KEY,
    user_id   BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    action    TEXT NOT NULL,
    category  TEXT NOT NULL,
    risk      TEXT NOT NULL CHECK (risk IN ('low','medium','high')),
    allowed   BOOLEAN NOT NULL,
    detail    TEXT,
    ip        TEXT,
    at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX staff_activity_user_idx ON staff_activity (user_id, at DESC);

CREATE TABLE security_incidents (
    id                  BIGSERIAL PRIMARY KEY,
    user_id             BIGINT REFERENCES users (id) ON DELETE SET NULL,
    staff_id_ref        BIGINT REFERENCES staff_ids (id) ON DELETE SET NULL,
    severity            TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    kind                TEXT NOT NULL,
    action              TEXT NOT NULL,
    expected_permission TEXT,
    reason              TEXT NOT NULL,
    ip                  TEXT,
    user_agent          TEXT,
    session_ref         TEXT,
    response            TEXT NOT NULL,
    lock_applied        BOOLEAN NOT NULL DEFAULT FALSE,
    status              TEXT NOT NULL DEFAULT 'open' CHECK (status IN
        ('open','under_review','confirmed','false_positive','escalated')),
    resolution_note     TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    reviewed_by         BIGINT REFERENCES users (id) ON DELETE SET NULL,
    reviewed_at         TIMESTAMPTZ,
    resolved_by         BIGINT REFERENCES users (id) ON DELETE SET NULL,
    resolved_at         TIMESTAMPTZ,
    preserved_log       JSONB NOT NULL DEFAULT '[]'
);
CREATE INDEX security_incidents_status_idx ON security_incidents (status, created_at DESC);

CREATE TABLE staff_notifications (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    title       TEXT NOT NULL,
    body        TEXT NOT NULL,
    incident_id BIGINT REFERENCES security_incidents (id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    read_at     TIMESTAMPTZ
);
CREATE INDEX staff_notifications_user_idx ON staff_notifications (user_id, created_at DESC);

CREATE TABLE permits (
    id               BIGSERIAL PRIMARY KEY,
    code             TEXT NOT NULL UNIQUE,
    discord_rule_id  TEXT,
    assignee_user_id BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    action           TEXT NOT NULL,
    bypass_rules     TEXT[] NOT NULL DEFAULT '{}',
    reason           TEXT NOT NULL,
    issued_by        BIGINT REFERENCES users (id) ON DELETE SET NULL,
    approved_by      BIGINT REFERENCES users (id) ON DELETE SET NULL,
    status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN
        ('pending','active','disabled','revoked','rejected')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX permits_assignee_idx ON permits (assignee_user_id, status);

CREATE TABLE permit_history (
    id         BIGSERIAL PRIMARY KEY,
    permit_id  BIGINT NOT NULL REFERENCES permits (id) ON DELETE CASCADE,
    event      TEXT NOT NULL,
    actor_id   BIGINT REFERENCES users (id) ON DELETE SET NULL,
    detail     TEXT,
    at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Append-only, hash-chained audit log; the triggers make UPDATE/DELETE/TRUNCATE fail.
CREATE TABLE staff_audit_log (
    seq            BIGSERIAL PRIMARY KEY,
    at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_user_id  BIGINT,
    actor_label    TEXT NOT NULL,
    action         TEXT NOT NULL,
    target_type    TEXT,
    target_id      TEXT,
    detail         JSONB NOT NULL DEFAULT '{}',
    ip             TEXT,
    prev_hash      TEXT NOT NULL,
    entry_hash     TEXT NOT NULL
);
CREATE FUNCTION staff_audit_log_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'staff_audit_log is append-only';
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER staff_audit_log_no_change BEFORE UPDATE OR DELETE ON staff_audit_log
    FOR EACH ROW EXECUTE FUNCTION staff_audit_log_immutable();
CREATE TRIGGER staff_audit_log_no_truncate BEFORE TRUNCATE ON staff_audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION staff_audit_log_immutable();
