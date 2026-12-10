# freebeamer-accounts

Garage memberships, roles and rights for FreeBeamer. Phase 1 of
[the services plan](https://github.com/freebeamer/core/blob/main/docs/vehicle-garage-accounts-services-plan.md).

> [!WARNING]
> Experimental software.

People sign in at the [auth service](https://github.com/freebeamer/auth),
which owns usernames, passwords and sessions. This service doesn't handle
passwords at all. An account here is keyed by the auth **tuner ID** and
records which garages the person belongs to and with which role:

| Role | Rights |
|---|---|
| `owner` | everything, including `garage.manage` |
| `manager` | members, devices, vehicles, maps, live data, transfers (requesting and approving) |
| `technician` | vehicles, maps, live data, requesting transfers |
| `viewer` | read vehicles, maps and live data |

## Signing in

1. Log in at auth: `POST /v1/login {username, password}` → `session_token`
   (valid for 24 hours).
2. Exchange it here: `POST /v1/tokens` with
   `Authorization: Bearer <session_token>` and an optional `{garage_id}`.
   Accounts asks auth whether the session is valid, then returns a
   **15-minute access token** for that garage: an Ed25519-signed JWT with the
   account, garage, role and rights. It never outlives the auth session.
3. Call the garage and vehicles services with the access token. They verify
   it locally with the keys at `/.well-known/jwks.json` (Go:
   `github.com/freebeamer/accounts/pkg/token`).
4. Exchange again before it expires. Logging out at auth, or revoking the
   tuner there, stops new access tokens immediately; one already issued stays
   valid until it expires.

## API

| Method and path | Auth | Purpose |
|---|---|---|
| `POST /v1/tokens` | auth session | `{garage_id?}` → access token. With several garages and no `garage_id`: `409 choose_garage` and the list. `403 no_garage`, `403 not_a_member`, `401 invalid_session`, `503 auth_unavailable`. |
| `GET /v1/me` | access token | Account, current garage, role, rights, all memberships |
| `GET /v1/garages/{garage}/members` | `members.manage` | List members |
| `POST /v1/garages/{garage}/members` | `members.manage` | `{username, role}` (they must have signed in once) or `{account_id, role}` with their tuner ID (works before that) |
| `PUT /v1/garages/{garage}/members/{account}` | `members.manage` | `{role}` |
| `DELETE /v1/garages/{garage}/members/{account}` | `members.manage` | Remove |
| `GET /.well-known/jwks.json` | none | Public keys for verifying access tokens |
| `GET /healthz` | none | Checks the database |

Nobody can grant a role above their own, or change or remove someone who
outranks them. A garage always keeps at least one owner. Member management
re-checks the caller's role in the database rather than trusting the token,
so a manager who was just removed can't keep changing members.

### Internal API

Served on a second port (`--internal-addr`, default `:8081`) that is never
published outside the Docker network. Every call needs
`Authorization: Bearer $FREEBEAMER_INTERNAL_TOKEN`. Without a token the
internal port isn't opened.

| Method and path | Purpose |
|---|---|
| `POST /internal/v1/garages/{garage}/owner` | `{account_id}` (tuner ID): make that person the first owner of a new garage. `409` if the garage already has or had members. Used by the garage service when it creates a garage. |

Other services verify access tokens with `token.NewRemoteVerifier(".../.well-known/jwks.json")`.
It caches the keys, refetches on an unknown key ID (at most every 30 seconds)
and at least every 10 minutes, and keeps the old keys during an accounts outage.

## Running

```sh
cd deploy
cp .env.example .env              # fill in every value
mkdir -p secrets
go run ../cmd/freebeamer-accounts keygen --out secrets/accounts-signing-key.pem
docker compose up -d --build
```

This starts `freebeamer-postgres` (one database and one role each for
accounts, garage and vehicles; not exposed outside the Docker network) and
`freebeamer-accounts` on `127.0.0.1:8096`. The schema is migrated on start.
`FREEBEAMER_AUTH_URL` must point at the auth service.

To set up the first garage, create the person at auth (it prints their
tuner ID), then create the garage with the
[garage service](https://github.com/freebeamer/garage), which makes them the
owner.

## Tests

```sh
FREEBEAMER_ACCOUNTS_TEST_DATABASE_URL=postgres://… go test ./...
```

The database tests skip without that variable. They create and drop their
own schemas, and sign in through the real auth service, run in-process.
CI runs them against a PostgreSQL service container.

## License

[MIT](LICENSE).
