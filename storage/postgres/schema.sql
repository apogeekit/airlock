CREATE TABLE airlock_pending_logins (
    state_digest bytea PRIMARY KEY,
    browser_digest bytea NOT NULL,
    ciphertext bytea NOT NULL,
    expires_at_ns bigint NOT NULL
);

CREATE INDEX airlock_pending_logins_expiry_idx ON airlock_pending_logins (expires_at_ns);

-- Periodically reclaim abandoned logins in the application's maintenance job.
-- DELETE FROM airlock_pending_logins
-- WHERE expires_at_ns <= EXTRACT(EPOCH FROM clock_timestamp()) * 1000000000;
