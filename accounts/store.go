package accounts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound         = errors.New("accounts: not found")
	ErrEmailTaken       = errors.New("accounts: email already registered")
	ErrUnknownRole      = errors.New("accounts: unknown role")
	ErrLastOwner        = errors.New("accounts: a garage must keep at least one owner")
	ErrSessionInvalid   = errors.New("accounts: login session invalid, expired or revoked")
	ErrAccountDisabled  = errors.New("accounts: account disabled")
	ErrInvalidEmail     = errors.New("accounts: invalid email")
	ErrInvalidName      = errors.New("accounts: display name required")
	ErrGarageHasMembers = errors.New("accounts: garage already has members")
)

type Account struct {
	ID           uuid.UUID  `json:"id"`
	Email        string     `json:"email"`
	DisplayName  string     `json:"display_name"`
	PasswordHash string     `json:"-"`
	CreatedAt    time.Time  `json:"created_at"`
	DisabledAt   *time.Time `json:"disabled_at,omitempty"`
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
	AccountID   uuid.UUID `json:"account_id"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name"`
	Role        string    `json:"role"`
	Since       time.Time `json:"since"`
}

type LoginSession struct {
	AccountID uuid.UUID
	GarageID  uuid.UUID
	ExpiresAt time.Time
}

// Store is the accounts database. Every method that removes access
// (disable, password change, membership revoke) also revokes the
// affected login sessions in the same transaction.
type Store struct{ pool *pgxpool.Pool }

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// NormalizeEmail trims and lower-cases; it is how emails are stored and
// looked up.
func NormalizeEmail(email string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	at := strings.LastIndexByte(email, '@')
	if len(email) > 254 || at < 1 || at == len(email)-1 || strings.ContainsAny(email, " \t\r\n") {
		return "", ErrInvalidEmail
	}
	return email, nil
}

func (s *Store) CreateAccount(ctx context.Context, email, displayName, passwordHash string) (Account, error) {
	email, err := NormalizeEmail(email)
	if err != nil {
		return Account{}, err
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" || len(displayName) > 200 {
		return Account{}, ErrInvalidName
	}
	a := Account{ID: uuid.New(), Email: email, DisplayName: displayName, PasswordHash: passwordHash, CreatedAt: now()}
	_, err = s.pool.Exec(ctx, `INSERT INTO accounts (id, email, display_name, password_hash, created_at) VALUES ($1,$2,$3,$4,$5)`,
		a.ID, a.Email, a.DisplayName, a.PasswordHash, a.CreatedAt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return Account{}, ErrEmailTaken
	}
	return a, err
}

const accountColumns = `id, email, display_name, password_hash, created_at, disabled_at`

func scanAccount(row pgx.Row) (Account, error) {
	var a Account
	err := row.Scan(&a.ID, &a.Email, &a.DisplayName, &a.PasswordHash, &a.CreatedAt, &a.DisabledAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	return a, err
}

func (s *Store) AccountByEmail(ctx context.Context, email string) (Account, error) {
	email, err := NormalizeEmail(email)
	if err != nil {
		return Account{}, ErrNotFound
	}
	return scanAccount(s.pool.QueryRow(ctx, `SELECT `+accountColumns+` FROM accounts WHERE email = $1`, email))
}

func (s *Store) AccountByID(ctx context.Context, id uuid.UUID) (Account, error) {
	return scanAccount(s.pool.QueryRow(ctx, `SELECT `+accountColumns+` FROM accounts WHERE id = $1`, id))
}

// SetPassword replaces the hash and signs the account out everywhere.
func (s *Store) SetPassword(ctx context.Context, id uuid.UUID, hash string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE accounts SET password_hash = $2 WHERE id = $1`, id, hash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return revokeSessions(ctx, tx, `account_id = $1`, id)
	})
}

// DisableAccount blocks login and refresh and revokes every session.
func (s *Store) DisableAccount(ctx context.Context, id uuid.UUID) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE accounts SET disabled_at = COALESCE(disabled_at, $2) WHERE id = $1`, id, now())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return revokeSessions(ctx, tx, `account_id = $1`, id)
	})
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
		SELECT a.id, a.email, a.display_name, m.role_id, m.created_at
		FROM memberships m JOIN accounts a ON a.id = m.account_id
		WHERE m.garage_id = $1 AND m.revoked_at IS NULL AND a.disabled_at IS NULL
		ORDER BY a.display_name, a.email`, garageID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Member, error) {
		var m Member
		err := row.Scan(&m.AccountID, &m.Email, &m.DisplayName, &m.Role, &m.Since)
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
		SELECT count(*) FROM memberships m JOIN accounts a ON a.id = m.account_id
		WHERE m.garage_id = $1 AND m.account_id <> $2 AND m.role_id = 'owner'
		  AND m.revoked_at IS NULL AND a.disabled_at IS NULL`, garageID, accountID).Scan(&n)
	return n, err
}

// GrantMembership adds the account to the garage with role, or changes
// its role. Demoting the last owner is refused. A role change revokes
// the account's sessions for that garage so new rights take effect at
// the next login rather than lingering in refresh tokens.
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
		if err != nil {
			return err
		}
		if current != "" {
			return revokeSessions(ctx, tx, `account_id = $1 AND garage_id = $2`, accountID, garageID)
		}
		return nil
	})
}

// BootstrapOwner makes the account the first owner of a new garage. It
// refuses if the garage has ever had a membership, so the internal API
// can't be used to take over an existing garage.
func (s *Store) BootstrapOwner(ctx context.Context, accountID, garageID uuid.UUID) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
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
		_, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, garage_id, role_id, created_at) VALUES ($1,$2,'owner',$3)`,
			accountID, garageID, now())
		return err
	})
}

// RevokeMembership removes the account from the garage and signs it out
// of that garage. Removing the last owner is refused.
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
		if _, err := tx.Exec(ctx, `UPDATE memberships SET revoked_at=$3 WHERE account_id=$1 AND garage_id=$2`,
			accountID, garageID, now()); err != nil {
			return err
		}
		return revokeSessions(ctx, tx, `account_id = $1 AND garage_id = $2`, accountID, garageID)
	})
}

func (s *Store) CreateLoginSession(ctx context.Context, tokenHash string, accountID, garageID uuid.UUID, expiresAt time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO login_sessions (token_hash, account_id, garage_id, issued_at, expires_at) VALUES ($1,$2,$3,$4,$5)`,
		tokenHash, accountID, garageID, now(), expiresAt)
	return err
}

// RotateLoginSession atomically revokes the session behind oldHash and
// issues newHash for the same account and garage. A refresh token can
// therefore be used once; a replay of a used token fails.
func (s *Store) RotateLoginSession(ctx context.Context, oldHash, newHash string, expiresAt time.Time) (LoginSession, error) {
	var ls LoginSession
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE login_sessions SET revoked_at = $2
			WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2
			RETURNING account_id, garage_id`, oldHash, now()).Scan(&ls.AccountID, &ls.GarageID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSessionInvalid
		}
		if err != nil {
			return err
		}
		ls.ExpiresAt = expiresAt
		_, err = tx.Exec(ctx, `INSERT INTO login_sessions (token_hash, account_id, garage_id, issued_at, expires_at) VALUES ($1,$2,$3,$4,$5)`,
			newHash, ls.AccountID, ls.GarageID, now(), expiresAt)
		return err
	})
	return ls, err
}

// RevokeLoginSession is idempotent: revoking an unknown or already
// revoked token succeeds, so logout can't be used to probe tokens.
func (s *Store) RevokeLoginSession(ctx context.Context, tokenHash string) error {
	_, err := s.pool.Exec(ctx, `UPDATE login_sessions SET revoked_at = $2 WHERE token_hash = $1 AND revoked_at IS NULL`, tokenHash, now())
	return err
}

func revokeSessions(ctx context.Context, tx pgx.Tx, where string, args ...any) error {
	args = append(args, now())
	_, err := tx.Exec(ctx, fmt.Sprintf(`UPDATE login_sessions SET revoked_at = $%d WHERE revoked_at IS NULL AND %s`, len(args), where), args...)
	return err
}

func now() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }
