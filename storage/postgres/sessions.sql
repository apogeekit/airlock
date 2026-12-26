-- Independent of schema.sql (pending logins). Apply once before using NewSessionStore.
CREATE TABLE airlock_sessions (
    session_digest bytea PRIMARY KEY,
    ciphertext bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    -- Let waiters distinguish a failed attempt from a successful no-op
    -- without storing provider errors.
    refresh_failed boolean NOT NULL DEFAULT false,
    -- NULL is idle. A past deadline means the outcome is uncertain, never
    -- permission to take over the refresh. Only a fresh login can replace it.
    refresh_until timestamptz
);

CREATE INDEX airlock_sessions_created_idx ON airlock_sessions (created_at);

-- Optional maintenance for an application with a 30-day retention policy.
-- DELETE FROM airlock_sessions WHERE created_at < clock_timestamp() - interval '30 days';
