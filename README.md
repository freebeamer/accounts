# freebeamer-accounts

People, logins and rights for FreeBeamer. Phase 1 of
[the services plan](../core/docs/vehicle-garage-accounts-services-plan.md).

An account belongs to garages through memberships. Each membership has a
role (`owner`, `manager`, `technician`, `viewer`) that grants a fixed set of
rights. Logging in picks one garage and returns:

- an **access token**: an Ed25519-signed JWT, valid for 15 minutes. It
  carries the account, garage, role and rights. The garage and vehicles
  services verify it locally with the keys at `/.well-known/jwks.json`;
  import `github.com/freebeamer/accounts/pkg/token`.
- a **refresh token**: opaque and valid for 30 days. Each one can be used
  once; refreshing returns a new one and re-reads the current rights.

Removing someone from a garage, changing their role, disabling their account
or changing their password revokes their refresh tokens at once. An access
token already issued stays valid until it expires (at most 15 minutes).
Member management re-checks the caller's role in the database, so a removed
manager can't keep using that window to change members.

## API

| Method and path | Auth | Purpose |
|---|---|---|
| `POST /v1/auth/login` | none | `{email, password, garage_id?}`. With several garages and no `garage_id`: `409 choose_garage` and the list. 10 failures per email (50 per IP) in 15 minutes → `429`. |
| `POST /v1/auth/refresh` | none | `{refresh_token}` → new access and refresh tokens |
| `POST /v1/auth/logout` | none | `{refresh_token}` → `204` |
| `GET /v1/me` | access token | Account, current garage, role, rights, all memberships |
| `PUT /v1/me/password` | access token | `{current_password, new_password}`; signs out everywhere |
| `GET /v1/garages/{garage}/members` | `members.manage` | List members |
| `POST /v1/garages/{garage}/members` | `members.manage` | `{email, role}`: add an existing account |
| `PUT /v1/garages/{garage}/members/{account}` | `members.manage` | `{role}`: change role |
| `DELETE /v1/garages/{garage}/members/{account}` | `members.manage` | Remove |
| `POST /v1/register` | none | Only with `--allow-registration` (off by default) |
| `GET /.well-known/jwks.json` | none | Public keys for verifying access tokens |
| `GET /healthz` | none | Checks the database |

### Internal API

Served on a second port (`--internal-addr`, default `:8081`) that is never
published outside the Docker network. Every call needs
`Authorization: Bearer $FREEBEAMER_INTERNAL_TOKEN`. Without a token the
internal port isn't opened.

| Method and path | Purpose |
|---|---|
| `POST /internal/v1/garages/{garage}/owner` | `{email}`: make an existing account the first owner of a new garage. `409` if the garage already has or had members. Used by the garage service when it creates a garage. |

Other services verify access tokens with `token.NewRemoteVerifier(".../.well-known/jwks.json")`.
It caches the keys, refetches on an unknown key ID (at most every 30 seconds)
and at least every 10 minutes, and keeps the old keys during an accounts outage.

Nobody can grant a role above their own, or change or remove someone who
outranks them. A garage always keeps at least one active owner. Passwords
are 12–256 characters, hashed with argon2id.

## Running

```sh
cd deploy
cp .env.example .env              # fill in every password
mkdir -p secrets
go run ../cmd/freebeamer-accounts keygen --out secrets/accounts-signing-key.pem
docker compose up -d --build
```

This starts `freebeamer-postgres` (one database and one role each for
accounts, garage and vehicles; not exposed outside the Docker network) and
`freebeamer-accounts` on `127.0.0.1:8096`. The schema is migrated on start.

Create the first account with the CLI, then create its garage with the
garage service, which makes that account the owner:

```sh
docker exec -i freebeamer-accounts /app/freebeamer-accounts account create --email owner@example.com --name "Owner" <<< 'a-long-password'
```

## Tests

```sh
go test ./...
```

The database tests skip unless `FREEBEAMER_ACCOUNTS_TEST_DATABASE_URL` points
at a PostgreSQL where they may create and drop schemas. Each test uses its own
schema.
