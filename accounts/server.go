package accounts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/freebeamer/accounts/pkg/token"
	"github.com/google/uuid"
)

type Config struct {
	Store  *Store
	Signer *token.Signer
	// AccessTTL defaults to 15 minutes. Revoking access takes effect
	// for refresh at once, but an access token already issued stays
	// valid until it expires; keep this short.
	AccessTTL time.Duration
	// RefreshTTL defaults to 30 days.
	RefreshTTL time.Duration
	// AllowRegistration enables POST /v1/register. Off by default:
	// accounts are then created with the CLI.
	AllowRegistration bool
	// TrustProxy takes the client IP from X-Real-IP (set by the nginx
	// in front of the service) for login rate limiting.
	TrustProxy bool
	// InternalToken authorizes the service-to-service API, which is
	// served on its own listener that is never published outside the
	// Docker network. Empty disables the internal API.
	InternalToken string
}

type Server struct {
	store             *Store
	signer            *token.Signer
	verifier          *token.Verifier
	accessTTL         time.Duration
	refreshTTL        time.Duration
	allowRegistration bool
	trustProxy        bool
	limiter           *limiter
	mux               *http.ServeMux
	internal          *http.ServeMux
	internalToken     string
}

func NewServer(cfg Config) (*Server, error) {
	if cfg.Store == nil || cfg.Signer == nil {
		return nil, errors.New("accounts: store and signer are required")
	}
	s := &Server{
		store:             cfg.Store,
		signer:            cfg.Signer,
		verifier:          token.NewVerifier(cfg.Signer.Public()),
		accessTTL:         orDefault(cfg.AccessTTL, 15*time.Minute),
		refreshTTL:        orDefault(cfg.RefreshTTL, 30*24*time.Hour),
		allowRegistration: cfg.AllowRegistration,
		trustProxy:        cfg.TrustProxy,
		limiter:           newLimiter(15*time.Minute, 10, 50),
		mux:               http.NewServeMux(),
		internal:          http.NewServeMux(),
		internalToken:     cfg.InternalToken,
	}
	s.internal.HandleFunc("POST /internal/v1/garages/{garage}/owner", s.requireInternal(s.bootstrapOwner))
	m := s.mux
	m.HandleFunc("GET /healthz", s.healthz)
	m.HandleFunc("GET /.well-known/jwks.json", s.jwks)
	m.HandleFunc("POST /v1/register", s.register)
	m.HandleFunc("POST /v1/auth/login", s.login)
	m.HandleFunc("POST /v1/auth/refresh", s.refresh)
	m.HandleFunc("POST /v1/auth/logout", s.logout)
	m.HandleFunc("GET /v1/me", s.authed(s.me))
	m.HandleFunc("PUT /v1/me/password", s.authed(s.changePassword))
	m.HandleFunc("GET /v1/garages/{garage}/members", s.authed(s.listMembers))
	m.HandleFunc("POST /v1/garages/{garage}/members", s.authed(s.addMember))
	m.HandleFunc("PUT /v1/garages/{garage}/members/{account}", s.authed(s.changeMember))
	m.HandleFunc("DELETE /v1/garages/{garage}/members/{account}", s.authed(s.removeMember))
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

func decode(w http.ResponseWriter, r *http.Request, into any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return false
	}
	return true
}

// ---- public endpoints ----

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	if err := s.store.pool.Ping(r.Context()); err != nil {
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

type registerRequest struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Password    string `json:"password"`
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if !s.allowRegistration {
		http.NotFound(w, r)
		return
	}
	var req registerRequest
	if !decode(w, r, &req) {
		return
	}
	account, err := s.createAccount(r.Context(), req)
	switch {
	case errors.Is(err, ErrWeakPassword), errors.Is(err, ErrInvalidEmail), errors.Is(err, ErrInvalidName):
		writeError(w, http.StatusBadRequest, "invalid", err.Error())
	case errors.Is(err, ErrEmailTaken):
		writeError(w, http.StatusConflict, "email_taken", "")
	case err != nil:
		internalError(w, r, err)
	default:
		writeJSON(w, http.StatusCreated, account)
	}
}

func (s *Server) createAccount(ctx context.Context, req registerRequest) (Account, error) {
	if _, err := NormalizeEmail(req.Email); err != nil {
		return Account{}, err
	}
	hash, err := HashPassword(req.Password)
	if err != nil {
		return Account{}, err
	}
	return s.store.CreateAccount(ctx, req.Email, req.DisplayName, hash)
}

type loginRequest struct {
	Email    string     `json:"email"`
	Password string     `json:"password"`
	GarageID *uuid.UUID `json:"garage_id,omitempty"`
}

type garageChoice struct {
	GarageID uuid.UUID `json:"garage_id"`
	Role     string    `json:"role"`
}

type tokenResponse struct {
	AccessToken      string    `json:"access_token"`
	TokenType        string    `json:"token_type"`
	ExpiresIn        int       `json:"expires_in"`
	RefreshToken     string    `json:"refresh_token"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
	Account          Account   `json:"account"`
	GarageID         uuid.UUID `json:"garage_id"`
	Role             string    `json:"role"`
	Rights           []string  `json:"rights"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !decode(w, r, &req) {
		return
	}
	email, _ := NormalizeEmail(req.Email)
	ip := s.clientIP(r)
	if !s.limiter.allow(email, ip) {
		w.Header().Set("Retry-After", "900")
		writeError(w, http.StatusTooManyRequests, "too_many_attempts", "too many failed logins; try again later")
		return
	}
	account, err := s.store.AccountByEmail(r.Context(), req.Email)
	if err != nil && !errors.Is(err, ErrNotFound) {
		internalError(w, r, err)
		return
	}
	hash := dummyHash
	if err == nil {
		hash = account.PasswordHash
	}
	ok, verr := VerifyPassword(hash, req.Password)
	if verr != nil {
		internalError(w, r, verr)
		return
	}
	if err != nil || !ok || account.DisabledAt != nil {
		s.limiter.fail(email, ip)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid email or password")
		return
	}
	s.limiter.reset(email)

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

	refresh, refreshHash, err := newRefreshToken()
	if err != nil {
		internalError(w, r, err)
		return
	}
	expires := now().Add(s.refreshTTL)
	if err := s.store.CreateLoginSession(r.Context(), refreshHash, account.ID, chosen.GarageID, expires); err != nil {
		internalError(w, r, err)
		return
	}
	s.issue(w, r, account, *chosen, refresh, expires)
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

func (s *Server) refresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if !decode(w, r, &req) {
		return
	}
	refresh, newHash, err := newRefreshToken()
	if err != nil {
		internalError(w, r, err)
		return
	}
	expires := now().Add(s.refreshTTL)
	session, err := s.store.RotateLoginSession(r.Context(), hashToken(req.RefreshToken), newHash, expires)
	if errors.Is(err, ErrSessionInvalid) {
		writeError(w, http.StatusUnauthorized, "invalid_refresh_token", "")
		return
	}
	if err != nil {
		internalError(w, r, err)
		return
	}
	// Rights are re-read on every refresh, so role changes and removals
	// apply within one access-token lifetime.
	account, err := s.store.AccountByID(r.Context(), session.AccountID)
	if err == nil && account.DisabledAt != nil {
		err = ErrAccountDisabled
	}
	var membership Membership
	if err == nil {
		membership, err = s.store.Membership(r.Context(), session.AccountID, session.GarageID)
	}
	if err != nil {
		if rerr := s.store.RevokeLoginSession(r.Context(), newHash); rerr != nil {
			log.Printf("accounts: revoke after failed refresh: %v", rerr)
		}
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrAccountDisabled) {
			writeError(w, http.StatusUnauthorized, "invalid_refresh_token", "")
			return
		}
		internalError(w, r, err)
		return
	}
	s.issue(w, r, account, membership, refresh, expires)
}

func (s *Server) issue(w http.ResponseWriter, r *http.Request, account Account, m Membership, refresh string, refreshExpires time.Time) {
	issued := time.Now()
	access, err := s.signer.Sign(token.Claims{
		AccountID: account.ID.String(),
		Name:      account.DisplayName,
		GarageID:  m.GarageID.String(),
		Role:      m.Role,
		Rights:    m.Rights,
		IssuedAt:  issued.Unix(),
		ExpiresAt: issued.Add(s.accessTTL).Unix(),
		ID:        uuid.NewString(),
	})
	if err != nil {
		internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken: access, TokenType: "Bearer", ExpiresIn: int(s.accessTTL / time.Second),
		RefreshToken: refresh, RefreshExpiresAt: refreshExpires,
		Account: account, GarageID: m.GarageID, Role: m.Role, Rights: m.Rights,
	})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if !decode(w, r, &req) {
		return
	}
	if err := s.store.RevokeLoginSession(r.Context(), hashToken(req.RefreshToken)); err != nil {
		internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- authenticated endpoints ----

type authedHandler func(w http.ResponseWriter, r *http.Request, c token.Claims)

func (s *Server) authed(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || raw == "" {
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
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "unauthorized", "")
			return
		}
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

type passwordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, c token.Claims) {
	var req passwordRequest
	if !decode(w, r, &req) {
		return
	}
	id, _ := uuid.Parse(c.AccountID)
	account, err := s.store.AccountByID(r.Context(), id)
	if err != nil {
		internalError(w, r, err)
		return
	}
	ok, err := VerifyPassword(account.PasswordHash, req.CurrentPassword)
	if err != nil {
		internalError(w, r, err)
		return
	}
	if !ok {
		writeError(w, http.StatusForbidden, "invalid_credentials", "current password is wrong")
		return
	}
	hash, err := HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	if err := s.store.SetPassword(r.Context(), id, hash); err != nil {
		internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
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

type memberRequest struct {
	Email string `json:"email,omitempty"`
	Role  string `json:"role"`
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
	account, err := s.store.AccountByEmail(r.Context(), req.Email)
	if errors.Is(err, ErrNotFound) || (err == nil && account.DisabledAt != nil) {
		writeError(w, http.StatusNotFound, "account_not_found", "no active account with that email")
		return
	}
	if err != nil {
		internalError(w, r, err)
		return
	}
	var target *Membership
	if existing, err := s.store.Membership(r.Context(), account.ID, garageID); err == nil {
		target = &existing
	} else if !errors.Is(err, ErrNotFound) {
		internalError(w, r, err)
		return
	}
	if !s.canAssign(w, r, caller, req.Role, target) {
		return
	}
	s.grant(w, r, account.ID, garageID, req.Role, caller.AccountID, http.StatusCreated)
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
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if s.internalToken == "" || !ok || subtle.ConstantTimeCompare([]byte(raw), []byte(s.internalToken)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized", "")
			return
		}
		next(w, r)
	}
}

type ownerRequest struct {
	Email string `json:"email"`
}

// bootstrapOwner makes an existing account the first owner of a garage
// the garage service has just created.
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
	account, err := s.store.AccountByEmail(r.Context(), req.Email)
	if errors.Is(err, ErrNotFound) || (err == nil && account.DisabledAt != nil) {
		writeError(w, http.StatusNotFound, "account_not_found", "no active account with that email")
		return
	}
	if err != nil {
		internalError(w, r, err)
		return
	}
	switch err := s.store.BootstrapOwner(r.Context(), account.ID, garageID); {
	case errors.Is(err, ErrGarageHasMembers):
		writeError(w, http.StatusConflict, "garage_has_members", "")
	case err != nil:
		internalError(w, r, err)
	default:
		writeJSON(w, http.StatusCreated, map[string]any{"account_id": account.ID, "display_name": account.DisplayName})
	}
}

// ---- helpers ----

func (s *Server) clientIP(r *http.Request) string {
	if s.trustProxy {
		if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func newRefreshToken() (raw, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, hashToken(raw), nil
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func orDefault(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}
