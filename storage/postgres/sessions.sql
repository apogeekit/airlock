-- Independent of schema.sql (pending logins). Run before using NewSessionStore.
CREATE TABLE IF NOT EXISTS airlock_sessions (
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

-- Also upgrade the original six-column table without rewriting encrypted
-- records. Existing sessions use key 1 and have no absolute deadline.
ALTER TABLE airlock_sessions
    ADD COLUMN IF NOT EXISTS key_version integer NOT NULL DEFAULT 1 CHECK (key_version > 0),
    ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    ADD COLUMN IF NOT EXISTS expires_at timestamptz;

CREATE INDEX IF NOT EXISTS airlock_sessions_created_idx ON airlock_sessions (created_at);
CREATE INDEX IF NOT EXISTS airlock_sessions_expiry_idx ON airlock_sessions (expires_at)
    WHERE expires_at IS NOT NULL AND octet_length(ciphertext) > 0;

-- Optional maintenance. Erase expired credentials but keep the digest so
-- a delayed Save cannot insert the same login with a new deadline.
-- UPDATE airlock_sessions SET ciphertext = ''::bytea, updated_at = clock_timestamp()
-- WHERE expires_at <= CURRENT_TIMESTAMP AND octet_length(ciphertext) > 0;
