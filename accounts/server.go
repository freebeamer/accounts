package accounts

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/freebeamer/accounts/pkg/token"
	"github.com/google/uuid"
)

type Config struct {
	Store *Store
	// Auth resolves the auth-service session a client presents when it
	// asks for an access token.
	Auth   Authenticator
	Signer *token.Signer
	// AccessTTL defaults to 15 minutes. A token never outlives the auth
	// session it was exchanged from. Removing someone from a garage stops
	// new tokens at once; a token already issued stays valid until it
	// expires, so keep this short.
	AccessTTL time.Duration
	// InternalToken authorizes the service-to-service API, which is
	// served on its own listener that is never published outside the
	// Docker network. Empty disables the internal API.
	InternalToken string
}

type Server struct {
	store         *Store
	auth          Authenticator
	signer        *token.Signer
	verifier      *token.Verifier
	accessTTL     time.Duration
	internalToken string
	mux           *http.ServeMux
	internal      *http.ServeMux
}

func NewServer(cfg Config) (*Server, error) {
	if cfg.Store == nil || cfg.Signer == nil || cfg.Auth == nil {
		return nil, errors.New("accounts: store, auth and signer are required")
	}
	s := &Server{
		store:         cfg.Store,
		auth:          cfg.Auth,
		signer:        cfg.Signer,
		verifier:      token.NewVerifier(cfg.Signer.Public()),
		accessTTL:     orDefault(cfg.AccessTTL, 15*time.Minute),
		internalToken: cfg.InternalToken,
		mux:           http.NewServeMux(),
		internal:      http.NewServeMux(),
	}
	m := s.mux
	m.HandleFunc("GET /healthz", s.healthz)
	m.HandleFunc("GET /.well-known/jwks.json", s.jwks)
	m.HandleFunc("POST /v1/tokens", s.exchange)
	m.HandleFunc("GET /v1/me", s.authed(s.me))
	m.HandleFunc("GET /v1/garages/{garage}/members", s.authed(s.listMembers))
	m.HandleFunc("POST /v1/garages/{garage}/members", s.authed(s.addMember))
	m.HandleFunc("PUT /v1/garages/{garage}/members/{account}", s.authed(s.changeMember))
	m.HandleFunc("DELETE /v1/garages/{garage}/members/{account}", s.authed(s.removeMember))
	s.internal.HandleFunc("POST /internal/v1/garages/{garage}/owner", s.requireInternal(s.bootstrapOwner))
	return s, nil
}

func (s *Server) Handler() http.Handler { return s.mux }

// InternalHandler serves the service-to-service API.
func (s *Server) InternalHandler() http.Handler { return s.internal }

// Serve runs the public listener on addr and, when an internal token is
// configured and internalAddr is set, the internal listener, until ctx
// is cancelled; then it shuts both down gracefully.
func (s *Server) Serve(ctx context.Context, addr, internalAddr string) error {
	servers := []*http.Server{{Addr: addr, Handler: s.mux, ReadHeaderTimeout: 10 * time.Second}}
	if s.internalToken != "" && internalAddr != "" {
		servers = append(servers, &http.Server{Addr: internalAddr, Handler: s.internal, ReadHeaderTimeout: 10 * time.Second})
	}
	errCh := make(chan error, len(servers))
	for _, srv := range servers {
		go func() { errCh <- srv.ListenAndServe() }()
	}
	var err error
	select {
	case err = <-errCh:
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		if serr := srv.Shutdown(shutdown); err == nil {
			err = serr
		}
	}
	return err
}

// ---- responses ----

type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorBody{Error: code, Message: message})
}

func internalError(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("accounts: %s %s: %v", r.Method, r.URL.Path, err)
	writeError(w, http.StatusInternalServerError, "internal", "")
}

// decode reads a JSON body; an empty body decodes as {}.
func decode(w http.ResponseWriter, r *http.Request, into any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return false
	}
	return true
}

func bearer(r *http.Request) string {
	raw, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if raw == r.Header.Get("Authorization") {
		return ""
	}
	return raw
}

// ---- public endpoints ----

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ping(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database_unavailable", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) jwks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	json.NewEncoder(w).Encode(token.JWKS{Keys: []token.JWK{token.PublicJWK(s.signer.Public())}})
}

type exchangeRequest struct {
	GarageID *uuid.UUID `json:"garage_id,omitempty"`
}

type garageChoice struct {
	GarageID uuid.UUID `json:"garage_id"`
	Role     string    `json:"role"`
}

type tokenResponse struct {
	AccessToken string    `json:"access_token"`
	TokenType   string    `json:"token_type"`
	ExpiresIn   int       `json:"expires_in"`
	ExpiresAt   time.Time `json:"expires_at"`
	Account     Account   `json:"account"`
	GarageID    uuid.UUID `json:"garage_id"`
	Role        string    `json:"role"`
	Rights      []string  `json:"rights"`
}

// exchange turns an auth-service session (Authorization: Bearer <auth
// session token>) into a short-lived access token for one garage. Each
// call asks auth whether the session is still valid, so logging out at
// auth or revoking the tuner stops new tokens immediately. Clients call
// it again before the access token expires.
func (s *Server) exchange(w http.ResponseWriter, r *http.Request) {
	session := bearer(r)
	if session == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized", "send the auth session token as a bearer token")
		return
	}
	var req exchangeRequest
	if !decode(w, r, &req) {
		return
	}
	identity, err := s.auth.Introspect(r.Context(), session)
	switch {
	case errors.Is(err, ErrUnauthenticated):
		writeError(w, http.StatusUnauthorized, "invalid_session", "auth session is invalid or expired; log in again")
		return
	case err != nil:
		log.Printf("accounts: introspect: %v", err)
		writeError(w, http.StatusServiceUnavailable, "auth_unavailable", "")
		return
	}
	account, err := s.store.SeenAccount(r.Context(), identity.TunerID, identity.Username)
	if err != nil {
		internalError(w, r, err)
		return
	}
	memberships, err := s.store.Memberships(r.Context(), account.ID)
	if err != nil {
		internalError(w, r, err)
		return
	}
	var chosen *Membership
	switch {
	case len(memberships) == 0:
		writeError(w, http.StatusForbidden, "no_garage", "this account is not a member of any garage")
		return
	case req.GarageID != nil:
		for i := range memberships {
			if memberships[i].GarageID == *req.GarageID {
				chosen = &memberships[i]
			}
		}
		if chosen == nil {
			writeError(w, http.StatusForbidden, "not_a_member", "this account is not a member of that garage")
			return
		}
	case len(memberships) == 1:
		chosen = &memberships[0]
	default:
		choices := make([]garageChoice, len(memberships))
		for i, m := range memberships {
			choices[i] = garageChoice{GarageID: m.GarageID, Role: m.Role}
		}
		writeJSON(w, http.StatusConflict, map[string]any{"error": "choose_garage", "garages": choices})
		return
	}

	issued := time.Now()
	expires := issued.Add(s.accessTTL)
	if !identity.ExpiresAt.IsZero() && identity.ExpiresAt.Before(expires) {
		expires = identity.ExpiresAt
	}
	access, err := s.signer.Sign(token.Claims{
		AccountID: account.ID.String(),
		Name:      account.Username,
		GarageID:  chosen.GarageID.String(),
		Role:      chosen.Role,
		Rights:    chosen.Rights,
		IssuedAt:  issued.Unix(),
		ExpiresAt: expires.Unix(),
		ID:        uuid.NewString(),
	})
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken: access, TokenType: "Bearer",
		ExpiresIn: int(expires.Sub(issued) / time.Second), ExpiresAt: time.Unix(expires.Unix(), 0).UTC(),
		Account: account, GarageID: chosen.GarageID, Role: chosen.Role, Rights: chosen.Rights,
	})
}

// ---- authenticated endpoints (accounts access token) ----

type authedHandler func(w http.ResponseWriter, r *http.Request, c token.Claims)

func (s *Server) authed(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw := bearer(r)
		if raw == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing bearer token")
			return
		}
		claims, err := s.verifier.Verify(raw)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or expired access token")
			return
		}
		next(w, r, claims)
	}
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, c token.Claims) {
	id, err := uuid.Parse(c.AccountID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "")
		return
	}
	account, err := s.store.AccountByID(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "")
		return
	}
	if err != nil {
		internalError(w, r, err)
		return
	}
	memberships, err := s.store.Memberships(r.Context(), id)
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"account": account, "garage_id": c.GarageID, "role": c.Role, "rights": c.Rights, "memberships": memberships,
	})
}

// managerOf checks the caller may manage members of the garage in the
// path. It re-reads the caller's membership from the database instead
// of trusting the token's rights, so a manager who was just removed
// can't keep changing members until their access token expires.
func (s *Server) managerOf(w http.ResponseWriter, r *http.Request, c token.Claims) (uuid.UUID, Membership, bool) {
	garageID, err := uuid.Parse(r.PathValue("garage"))
	if err != nil || garageID.String() != c.GarageID {
		writeError(w, http.StatusNotFound, "not_found", "")
		return uuid.Nil, Membership{}, false
	}
	accountID, _ := uuid.Parse(c.AccountID)
	m, err := s.store.Membership(r.Context(), accountID, garageID)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusForbidden, "forbidden", "")
		return uuid.Nil, Membership{}, false
	}
	if err != nil {
		internalError(w, r, err)
		return uuid.Nil, Membership{}, false
	}
	if !(token.Claims{Rights: m.Rights}).Has("members.manage") {
		writeError(w, http.StatusForbidden, "forbidden", "requires members.manage")
		return uuid.Nil, Membership{}, false
	}
	return garageID, m, true
}

func (s *Server) listMembers(w http.ResponseWriter, r *http.Request, c token.Claims) {
	garageID, _, ok := s.managerOf(w, r, c)
	if !ok {
		return
	}
	members, err := s.store.ListMembers(r.Context(), garageID)
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": members})
}

// memberRequest names the person by auth username (they must have
// signed in to FreeBeamer once) or by auth tuner ID (works before they
// have).
type memberRequest struct {
	Username  string     `json:"username,omitempty"`
	AccountID *uuid.UUID `json:"account_id,omitempty"`
	Role      string     `json:"role"`
}

// canAssign enforces that nobody grants a role above their own, or
// changes someone who outranks them.
func (s *Server) canAssign(w http.ResponseWriter, r *http.Request, caller Membership, role string, target *Membership) bool {
	rank, err := s.store.RoleRank(r.Context(), role)
	if errors.Is(err, ErrUnknownRole) {
		writeError(w, http.StatusBadRequest, "unknown_role", "")
		return false
	}
	if err != nil {
		internalError(w, r, err)
		return false
	}
	if rank > caller.RoleRank || (target != nil && target.RoleRank > caller.RoleRank) {
		writeError(w, http.StatusForbidden, "forbidden", "cannot grant or change a role above your own")
		return false
	}
	return true
}

func (s *Server) addMember(w http.ResponseWriter, r *http.Request, c token.Claims) {
	garageID, caller, ok := s.managerOf(w, r, c)
	if !ok {
		return
	}
	var req memberRequest
	if !decode(w, r, &req) {
		return
	}
	var accountID uuid.UUID
	switch {
	case req.AccountID != nil && req.Username == "":
		accountID = *req.AccountID
	case req.AccountID == nil && req.Username != "":
		account, err := s.store.AccountByUsername(r.Context(), req.Username)
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "account_not_found",
				"no one with that username has signed in yet; ask them to sign in once, or use their tuner ID as account_id")
			return
		}
		if err != nil {
			internalError(w, r, err)
			return
		}
		accountID = account.ID
	default:
		writeError(w, http.StatusBadRequest, "invalid", "give exactly one of username or account_id")
		return
	}
	var target *Membership
	if existing, err := s.store.Membership(r.Context(), accountID, garageID); err == nil {
		target = &existing
	} else if !errors.Is(err, ErrNotFound) {
		internalError(w, r, err)
		return
	}
	if !s.canAssign(w, r, caller, req.Role, target) {
		return
	}
	if req.AccountID != nil {
		// A tuner ID that hasn't signed in yet gets its account row now.
		if err := s.store.CreatePendingAccount(r.Context(), accountID); err != nil {
			internalError(w, r, err)
			return
		}
	}
	s.grant(w, r, accountID, garageID, req.Role, caller.AccountID, http.StatusCreated)
}

func (s *Server) changeMember(w http.ResponseWriter, r *http.Request, c token.Claims) {
	garageID, caller, ok := s.managerOf(w, r, c)
	if !ok {
		return
	}
	accountID, err := uuid.Parse(r.PathValue("account"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "")
		return
	}
	var req memberRequest
	if !decode(w, r, &req) {
		return
	}
	target, err := s.store.Membership(r.Context(), accountID, garageID)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		internalError(w, r, err)
		return
	}
	if !s.canAssign(w, r, caller, req.Role, &target) {
		return
	}
	s.grant(w, r, accountID, garageID, req.Role, caller.AccountID, http.StatusOK)
}

func (s *Server) grant(w http.ResponseWriter, r *http.Request, accountID, garageID uuid.UUID, role string, by uuid.UUID, status int) {
	err := s.store.GrantMembership(r.Context(), accountID, garageID, role, &by)
	switch {
	case errors.Is(err, ErrLastOwner):
		writeError(w, http.StatusConflict, "last_owner", "a garage must keep at least one owner")
	case errors.Is(err, ErrUnknownRole):
		writeError(w, http.StatusBadRequest, "unknown_role", "")
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "")
	case err != nil:
		internalError(w, r, err)
	default:
		m, err := s.store.Membership(r.Context(), accountID, garageID)
		if err != nil {
			internalError(w, r, err)
			return
		}
		writeJSON(w, status, m)
	}
}

func (s *Server) removeMember(w http.ResponseWriter, r *http.Request, c token.Claims) {
	garageID, caller, ok := s.managerOf(w, r, c)
	if !ok {
		return
	}
	accountID, err := uuid.Parse(r.PathValue("account"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "")
		return
	}
	target, err := s.store.Membership(r.Context(), accountID, garageID)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "")
		return
	}
	if err != nil {
		internalError(w, r, err)
		return
	}
	if target.RoleRank > caller.RoleRank {
		writeError(w, http.StatusForbidden, "forbidden", "cannot remove someone above your own role")
		return
	}
	switch err := s.store.RevokeMembership(r.Context(), accountID, garageID); {
	case errors.Is(err, ErrLastOwner):
		writeError(w, http.StatusConflict, "last_owner", "a garage must keep at least one owner")
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "")
	case err != nil:
		internalError(w, r, err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---- internal (service-to-service) ----

func (s *Server) requireInternal(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw := bearer(r)
		if s.internalToken == "" || raw == "" || subtle.ConstantTimeCompare([]byte(raw), []byte(s.internalToken)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized", "")
			return
		}
		next(w, r)
	}
}

type ownerRequest struct {
	// AccountID is the auth tuner ID (printed by `freebeamer-auth tuner create`).
	AccountID uuid.UUID `json:"account_id"`
}

// bootstrapOwner makes a tuner the first owner of a garage the garage
// service has just created. The tuner doesn't need to have signed in.
func (s *Server) bootstrapOwner(w http.ResponseWriter, r *http.Request) {
	garageID, err := uuid.Parse(r.PathValue("garage"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid garage id")
		return
	}
	var req ownerRequest
	if !decode(w, r, &req) {
		return
	}
	if req.AccountID == uuid.Nil {
		writeError(w, http.StatusBadRequest, "invalid", "account_id is required")
		return
	}
	account, err := s.store.BootstrapOwner(r.Context(), req.AccountID, garageID)
	switch {
	case errors.Is(err, ErrGarageHasMembers):
		writeError(w, http.StatusConflict, "garage_has_members", "")
	case err != nil:
		internalError(w, r, err)
	default:
		writeJSON(w, http.StatusCreated, map[string]any{"account_id": account.ID, "username": account.Username})
	}
}

func orDefault(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}
