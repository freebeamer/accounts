package accounts

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound         = errors.New("accounts: not found")
	ErrUnknownRole      = errors.New("accounts: unknown role")
	ErrLastOwner        = errors.New("accounts: a garage must keep at least one owner")
	ErrGarageHasMembers = errors.New("accounts: garage already has members")
)

// Account is one person, identified by their auth tuner ID. Username is
// empty until they first sign in.
type Account struct {
	ID         uuid.UUID  `json:"id"`
	Username   string     `json:"username,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
}

// Membership is an account's active role in one garage, with the rights
// that role grants.
type Membership struct {
	AccountID uuid.UUID `json:"account_id"`
	GarageID  uuid.UUID `json:"garage_id"`
	Role      string    `json:"role"`
	RoleRank  int       `json:"-"`
	Rights    []string  `json:"rights"`
}

// Member is one row of a garage's member list.
type Member struct {
	AccountID uuid.UUID `json:"account_id"`
	Username  string    `json:"username,omitempty"`
	Role      string    `json:"role"`
	Since     time.Time `json:"since"`
}

// Store is the accounts database: accounts, memberships and roles.
// Sessions and passwords are the auth service's.
type Store struct{ pool *pgxpool.Pool }

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

const accountColumns = `id, COALESCE(username, ''), created_at, last_seen_at`

func scanAccount(row pgx.Row) (Account, error) {
	var a Account
	err := row.Scan(&a.ID, &a.Username, &a.CreatedAt, &a.LastSeenAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	return a, err
}

// SeenAccount records a successful sign-in: it creates the account if
// it's new and stores the username auth reported. Auth never reuses a
// username, but if one somehow arrives that another account holds, the
// other account's (now stale) copy is cleared first.
func (s *Store) SeenAccount(ctx context.Context, id uuid.UUID, username string) (Account, error) {
	var a Account
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		t := now()
		if _, err := tx.Exec(ctx, `UPDATE accounts SET username = NULL WHERE username = $1 AND id <> $2`, username, id); err != nil {
			return err
		}
		var err error
		a, err = scanAccount(tx.QueryRow(ctx, `
			INSERT INTO accounts (id, username, created_at, last_seen_at) VALUES ($1, $2, $3, $3)
			ON CONFLICT (id) DO UPDATE SET username = EXCLUDED.username, last_seen_at = EXCLUDED.last_seen_at
			RETURNING `+accountColumns, id, username, t))
		return err
	})
	return a, err
}

// ensureAccount creates an account row for a tuner ID that hasn't
// signed in yet, so it can be given a membership in advance.
func ensureAccount(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	_, err := tx.Exec(ctx, `INSERT INTO accounts (id, created_at) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING`, id, now())
	return err
}

// CreatePendingAccount creates the account row for a tuner ID that
// hasn't signed in yet. It does nothing if the account exists.
func (s *Store) CreatePendingAccount(ctx context.Context, id uuid.UUID) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return ensureAccount(ctx, tx, id) })
}

func (s *Store) AccountByID(ctx context.Context, id uuid.UUID) (Account, error) {
	return scanAccount(s.pool.QueryRow(ctx, `SELECT `+accountColumns+` FROM accounts WHERE id = $1`, id))
}

func (s *Store) AccountByUsername(ctx context.Context, username string) (Account, error) {
	return scanAccount(s.pool.QueryRow(ctx, `SELECT `+accountColumns+` FROM accounts WHERE username = $1`, username))
}

const membershipQuery = `
SELECT m.account_id, m.garage_id, m.role_id, r.rank,
       COALESCE(array_agg(rr."right" ORDER BY rr."right") FILTER (WHERE rr."right" IS NOT NULL), '{}')
FROM memberships m
JOIN roles r ON r.id = m.role_id
LEFT JOIN role_rights rr ON rr.role_id = m.role_id
WHERE m.revoked_at IS NULL AND %s
GROUP BY m.account_id, m.garage_id, m.role_id, r.rank
ORDER BY m.garage_id`

func (s *Store) queryMemberships(ctx context.Context, where string, args ...any) ([]Membership, error) {
	rows, err := s.pool.Query(ctx, fmt.Sprintf(membershipQuery, where), args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Membership, error) {
		var m Membership
		err := row.Scan(&m.AccountID, &m.GarageID, &m.Role, &m.RoleRank, &m.Rights)
		return m, err
	})
}

// Memberships lists an account's active memberships.
func (s *Store) Memberships(ctx context.Context, accountID uuid.UUID) ([]Membership, error) {
	return s.queryMemberships(ctx, `m.account_id = $1`, accountID)
}

// Membership returns the account's active membership in garageID.
func (s *Store) Membership(ctx context.Context, accountID, garageID uuid.UUID) (Membership, error) {
	list, err := s.queryMemberships(ctx, `m.account_id = $1 AND m.garage_id = $2`, accountID, garageID)
	if err != nil {
		return Membership{}, err
	}
	if len(list) == 0 {
		return Membership{}, ErrNotFound
	}
	return list[0], nil
}

// RoleRank returns a role's rank, or ErrUnknownRole.
func (s *Store) RoleRank(ctx context.Context, role string) (int, error) {
	var rank int
	err := s.pool.QueryRow(ctx, `SELECT rank FROM roles WHERE id = $1`, role).Scan(&rank)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrUnknownRole
	}
	return rank, err
}

func (s *Store) ListMembers(ctx context.Context, garageID uuid.UUID) ([]Member, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT a.id, COALESCE(a.username, ''), m.role_id, m.created_at
		FROM memberships m JOIN accounts a ON a.id = m.account_id
		WHERE m.garage_id = $1 AND m.revoked_at IS NULL
		ORDER BY a.username NULLS LAST, a.id`, garageID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Member, error) {
		var m Member
		err := row.Scan(&m.AccountID, &m.Username, &m.Role, &m.Since)
		return m, err
	})
}

// lockGarage serializes membership changes within one garage so the
// last-owner check can't be raced.
func lockGarage(ctx context.Context, tx pgx.Tx, garageID uuid.UUID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))`, garageID)
	return err
}

func otherOwners(ctx context.Context, tx pgx.Tx, garageID, accountID uuid.UUID) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `
		SELECT count(*) FROM memberships
		WHERE garage_id = $1 AND account_id <> $2 AND role_id = 'owner' AND revoked_at IS NULL`,
		garageID, accountID).Scan(&n)
	return n, err
}

// GrantMembership adds the account to the garage with role, or changes
// its role. Demoting the last owner is refused. The account must exist
// (have signed in, or been set up as an owner).
func (s *Store) GrantMembership(ctx context.Context, accountID, garageID uuid.UUID, role string, by *uuid.UUID) error {
	if _, err := s.RoleRank(ctx, role); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockGarage(ctx, tx, garageID); err != nil {
			return err
		}
		var current string
		err := tx.QueryRow(ctx, `SELECT role_id FROM memberships WHERE account_id=$1 AND garage_id=$2 AND revoked_at IS NULL`,
			accountID, garageID).Scan(&current)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			current = ""
		case err != nil:
			return err
		}
		if current == role {
			return nil
		}
		if current == "owner" {
			n, err := otherOwners(ctx, tx, garageID, accountID)
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrLastOwner
			}
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO memberships (account_id, garage_id, role_id, created_at, created_by) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (account_id, garage_id) DO UPDATE
			SET role_id = EXCLUDED.role_id, revoked_at = NULL,
			    created_at = CASE WHEN memberships.revoked_at IS NULL THEN memberships.created_at ELSE EXCLUDED.created_at END,
			    created_by = CASE WHEN memberships.revoked_at IS NULL THEN memberships.created_by ELSE EXCLUDED.created_by END`,
			accountID, garageID, role, now(), by)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return ErrNotFound
		}
		return err
	})
}

// BootstrapOwner makes the tuner the first owner of a new garage,
// creating its account row if it has never signed in. It refuses if the
// garage has ever had a membership, so the internal API can't be used
// to take over an existing garage.
func (s *Store) BootstrapOwner(ctx context.Context, accountID, garageID uuid.UUID) (Account, error) {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockGarage(ctx, tx, garageID); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM memberships WHERE garage_id = $1)`, garageID).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrGarageHasMembers
		}
		if err := ensureAccount(ctx, tx, accountID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, garage_id, role_id, created_at) VALUES ($1,$2,'owner',$3)`,
			accountID, garageID, now())
		return err
	})
	if err != nil {
		return Account{}, err
	}
	return s.AccountByID(ctx, accountID)
}

// RevokeMembership removes the account from the garage. Removing the
// last owner is refused. Access tokens already issued for that garage
// expire within their lifetime; no new ones are issued.
func (s *Store) RevokeMembership(ctx context.Context, accountID, garageID uuid.UUID) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockGarage(ctx, tx, garageID); err != nil {
			return err
		}
		var role string
		err := tx.QueryRow(ctx, `SELECT role_id FROM memberships WHERE account_id=$1 AND garage_id=$2 AND revoked_at IS NULL`,
			accountID, garageID).Scan(&role)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if role == "owner" {
			n, err := otherOwners(ctx, tx, garageID, accountID)
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrLastOwner
			}
		}
		_, err = tx.Exec(ctx, `UPDATE memberships SET revoked_at=$3 WHERE account_id=$1 AND garage_id=$2`, accountID, garageID, now())
		return err
	})
}

func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

func now() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }
