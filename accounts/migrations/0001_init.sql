-- Accounts, garage memberships, roles/rights and login (refresh) sessions.
-- garage_id refers to a garage owned by the garage service; it is not a
-- foreign key because that table lives in another database.

CREATE TABLE accounts (
    id            UUID PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE CHECK (email = lower(btrim(email)) AND email <> ''),
    display_name  TEXT NOT NULL CHECK (btrim(display_name) <> ''),
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL,
    disabled_at   TIMESTAMPTZ
);

CREATE TABLE roles (
    id   TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    rank INTEGER NOT NULL UNIQUE  -- higher outranks lower; used to stop privilege escalation
);

CREATE TABLE role_rights (
    role_id TEXT NOT NULL REFERENCES roles(id),
    "right" TEXT NOT NULL,
    PRIMARY KEY (role_id, "right")
);

CREATE TABLE memberships (
    account_id UUID NOT NULL REFERENCES accounts(id),
    garage_id  UUID NOT NULL,
    role_id    TEXT NOT NULL REFERENCES roles(id),
    created_at TIMESTAMPTZ NOT NULL,
    created_by UUID REFERENCES accounts(id),
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (account_id, garage_id)
);

CREATE INDEX memberships_garage ON memberships (garage_id) WHERE revoked_at IS NULL;

CREATE TABLE login_sessions (
    token_hash TEXT PRIMARY KEY,           -- SHA-256 of the raw refresh token
    account_id UUID NOT NULL REFERENCES accounts(id),
    garage_id  UUID NOT NULL,
    issued_at  TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX login_sessions_account ON login_sessions (account_id, garage_id) WHERE revoked_at IS NULL;

INSERT INTO roles (id, name, rank) VALUES
    ('owner',      'Owner',      40),
    ('manager',    'Manager',    30),
    ('technician', 'Technician', 20),
    ('viewer',     'Viewer',     10);

INSERT INTO role_rights (role_id, "right")
SELECT 'owner', r FROM unnest(ARRAY[
    'garage.manage', 'members.manage', 'devices.pair',
    'vehicles.read', 'vehicles.write', 'maps.read', 'maps.upload',
    'live.record', 'live.read', 'vehicles.transfer', 'vehicles.transfer.approve']) AS r
UNION ALL
SELECT 'manager', r FROM unnest(ARRAY[
    'members.manage', 'devices.pair',
    'vehicles.read', 'vehicles.write', 'maps.read', 'maps.upload',
    'live.record', 'live.read', 'vehicles.transfer', 'vehicles.transfer.approve']) AS r
UNION ALL
SELECT 'technician', r FROM unnest(ARRAY[
    'vehicles.read', 'vehicles.write', 'maps.read', 'maps.upload',
    'live.record', 'live.read', 'vehicles.transfer']) AS r
UNION ALL
SELECT 'viewer', r FROM unnest(ARRAY['vehicles.read', 'maps.read', 'live.read']) AS r;
