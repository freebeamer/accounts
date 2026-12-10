-- Identity moves to the auth service (freebeamer/auth): logins,
-- passwords and sessions live there. An account here is keyed by the
-- auth tuner ID and only carries garage memberships and rights.

DROP TABLE login_sessions;

ALTER TABLE accounts
    DROP COLUMN email,
    DROP COLUMN display_name,
    DROP COLUMN password_hash,
    DROP COLUMN disabled_at,
    -- The auth username, refreshed on every token exchange. NULL until
    -- the person first signs in (an owner can be set up before that).
    ADD COLUMN username     TEXT UNIQUE CHECK (username IS NULL OR btrim(username) <> ''),
    ADD COLUMN last_seen_at TIMESTAMPTZ;

COMMENT ON COLUMN accounts.id IS 'auth tuner ID';
