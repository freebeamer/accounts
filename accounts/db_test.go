package accounts

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/freebeamer/accounts/pkg/token"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Database tests need a PostgreSQL the tests may create and drop
// schemas in, e.g.
//
//	FREEBEAMER_ACCOUNTS_TEST_DATABASE_URL=postgres://test:test@127.0.0.1:5432/accounts_test?sslmode=disable go test ./...
//
// Each test gets its own schema, dropped afterwards.
const testDBEnv = "FREEBEAMER_ACCOUNTS_TEST_DATABASE_URL"

func testStore(t *testing.T) *Store {
	t.Helper()
	url := os.Getenv(testDBEnv)
	if url == "" {
		t.Skipf("%s not set", testDBEnv)
	}
	ctx := context.Background()
	schema := "t_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("second migrate must be a no-op: %v", err)
	}
	return NewStore(pool)
}

func mustAccount(t *testing.T, s *Store, email string) Account {
	t.Helper()
	hash, err := HashPassword("password-" + email)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.CreateAccount(context.Background(), email, strings.Split(email, "@")[0], hash)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func activeSessions(t *testing.T, s *Store, account uuid.UUID) int {
	t.Helper()
	var n int
	if err := s.pool.QueryRow(context.Background(), `SELECT count(*) FROM login_sessions WHERE account_id=$1 AND revoked_at IS NULL`, account).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestStoreAccounts(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	a := mustAccount(t, s, "Tech@Garage.example")
	if a.Email != "tech@garage.example" {
		t.Fatalf("email = %q", a.Email)
	}
	if _, err := s.CreateAccount(ctx, "TECH@garage.example", "x", "h"); !errors.Is(err, ErrEmailTaken) {
		t.Fatalf("duplicate: %v", err)
	}
	got, err := s.AccountByEmail(ctx, " tech@GARAGE.example")
	if err != nil || got.ID != a.ID {
		t.Fatalf("lookup: %v %v", got, err)
	}
	if _, err := s.AccountByEmail(ctx, "nobody@x.example"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}

	garage := uuid.New()
	if err := s.GrantMembership(ctx, a.ID, garage, "technician", nil); err != nil {
		t.Fatal(err)
	}
	s.CreateLoginSession(ctx, "h1", a.ID, garage, time.Now().Add(time.Hour))
	s.CreateLoginSession(ctx, "h2", a.ID, uuid.New(), time.Now().Add(time.Hour))
	if err := s.DisableAccount(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if n := activeSessions(t, s, a.ID); n != 0 {
		t.Fatalf("disable left %d sessions", n)
	}
	if _, err := s.CreateAccount(ctx, "bad", "x", "h"); !errors.Is(err, ErrInvalidEmail) {
		t.Fatalf("bad email: %v", err)
	}
}

func TestStoreMembershipsAndOwners(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	owner, tech := mustAccount(t, s, "owner@g.example"), mustAccount(t, s, "tech@g.example")
	garage := uuid.New()

	if err := s.GrantMembership(ctx, owner.ID, garage, "owner", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantMembership(ctx, tech.ID, garage, "astronaut", nil); !errors.Is(err, ErrUnknownRole) {
		t.Fatalf("unknown role: %v", err)
	}
	if err := s.GrantMembership(ctx, tech.ID, garage, "technician", &owner.ID); err != nil {
		t.Fatal(err)
	}
	m, err := s.Membership(ctx, tech.ID, garage)
	if err != nil || m.Role != "technician" || !(token.Claims{Rights: m.Rights}).Has("live.record") || (token.Claims{Rights: m.Rights}).Has("members.manage") {
		t.Fatalf("membership = %+v %v", m, err)
	}

	// Last owner can't be demoted or removed.
	if err := s.GrantMembership(ctx, owner.ID, garage, "manager", nil); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("demote last owner: %v", err)
	}
	if err := s.RevokeMembership(ctx, owner.ID, garage); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("remove last owner: %v", err)
	}
	// A disabled co-owner doesn't count.
	if err := s.GrantMembership(ctx, tech.ID, garage, "owner", nil); err != nil {
		t.Fatal(err)
	}
	s.DisableAccount(ctx, tech.ID)
	if err := s.RevokeMembership(ctx, owner.ID, garage); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("disabled co-owner counted: %v", err)
	}

	// Role change revokes sessions for that garage only.
	viewer := mustAccount(t, s, "viewer@g.example")
	other := uuid.New()
	s.GrantMembership(ctx, viewer.ID, garage, "viewer", nil)
	s.GrantMembership(ctx, viewer.ID, other, "viewer", nil)
	s.CreateLoginSession(ctx, "v1", viewer.ID, garage, time.Now().Add(time.Hour))
	s.CreateLoginSession(ctx, "v2", viewer.ID, other, time.Now().Add(time.Hour))
	if err := s.GrantMembership(ctx, viewer.ID, garage, "technician", nil); err != nil {
		t.Fatal(err)
	}
	if n := activeSessions(t, s, viewer.ID); n != 1 {
		t.Fatalf("role change left %d sessions, want 1 (other garage)", n)
	}
	if err := s.RevokeMembership(ctx, viewer.ID, other); err != nil {
		t.Fatal(err)
	}
	if n := activeSessions(t, s, viewer.ID); n != 0 {
		t.Fatalf("revoke left %d sessions", n)
	}
	list, _ := s.Memberships(ctx, viewer.ID)
	if len(list) != 1 || list[0].GarageID != garage {
		t.Fatalf("memberships = %+v", list)
	}
	// Re-granting a revoked membership reactivates it.
	if err := s.GrantMembership(ctx, viewer.ID, other, "viewer", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Membership(ctx, viewer.ID, other); err != nil {
		t.Fatal(err)
	}
	members, _ := s.ListMembers(ctx, garage)
	if len(members) != 2 { // owner + viewer; disabled tech hidden
		t.Fatalf("members = %+v", members)
	}
}

func TestStoreRefreshRotation(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	a := mustAccount(t, s, "a@g.example")
	garage := uuid.New()
	s.CreateLoginSession(ctx, "old", a.ID, garage, time.Now().Add(time.Hour))
	ls, err := s.RotateLoginSession(ctx, "old", "new", time.Now().Add(time.Hour))
	if err != nil || ls.AccountID != a.ID || ls.GarageID != garage {
		t.Fatalf("rotate: %+v %v", ls, err)
	}
	if _, err := s.RotateLoginSession(ctx, "old", "newer", time.Now().Add(time.Hour)); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("replay: %v", err)
	}
	s.CreateLoginSession(ctx, "expired", a.ID, garage, time.Now().Add(-time.Second))
	if _, err := s.RotateLoginSession(ctx, "expired", "x", time.Now().Add(time.Hour)); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expired: %v", err)
	}
	if err := s.RevokeLoginSession(ctx, "new"); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeLoginSession(ctx, "never-existed"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateLoginSession(ctx, "new", "y", time.Now().Add(time.Hour)); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("after logout: %v", err)
	}
}

// ---- HTTP ----

type harness struct {
	t      *testing.T
	store  *Store
	srv    *httptest.Server
	public ed25519.PublicKey
}

func newHarness(t *testing.T, cfg Config) *harness {
	t.Helper()
	s := testStore(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	cfg.Store, cfg.Signer = s, token.NewSigner(key)
	server, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(server.Handler())
	t.Cleanup(srv.Close)
	return &harness{t: t, store: s, srv: srv, public: key.Public().(ed25519.PublicKey)}
}

func (h *harness) do(method, path, bearer string, body any, out any) int {
	h.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, &buf)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func (h *harness) login(email string, garage *uuid.UUID) tokenResponse {
	h.t.Helper()
	var tr tokenResponse
	// mustAccount derives the password from the normalized email; the
	// email itself is sent as given, to exercise case-insensitive login.
	normalized, _ := NormalizeEmail(email)
	if code := h.do("POST", "/v1/auth/login", "", loginRequest{Email: email, Password: "password-" + normalized, GarageID: garage}, &tr); code != 200 {
		h.t.Fatalf("login %s: %d", email, code)
	}
	return tr
}

func TestHTTPLoginRefreshLogout(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	a := mustAccount(t, h.store, "tech@g.example")
	garage := uuid.New()

	var e errorBody
	if code := h.do("POST", "/v1/auth/login", "", loginRequest{Email: a.Email, Password: "password-" + a.Email}, &e); code != 403 || e.Error != "no_garage" {
		t.Fatalf("no membership: %d %+v", code, e)
	}
	h.store.GrantMembership(ctx, a.ID, garage, "technician", nil)

	tr := h.login("TECH@g.example", nil)
	if tr.GarageID != garage || tr.Role != "technician" || tr.TokenType != "Bearer" || tr.ExpiresIn != 900 {
		t.Fatalf("login = %+v", tr)
	}
	// The JWKS endpoint publishes the key that verifies the token.
	var jwks token.JWKS
	h.do("GET", "/.well-known/jwks.json", "", nil, &jwks)
	keys, _ := jwks.PublicKeys()
	claims, err := token.NewVerifier(keys...).Verify(tr.AccessToken)
	if err != nil || claims.AccountID != a.ID.String() || claims.GarageID != garage.String() || !claims.Has("maps.upload") {
		t.Fatalf("claims = %+v %v", claims, err)
	}

	var me map[string]any
	if code := h.do("GET", "/v1/me", tr.AccessToken, nil, &me); code != 200 || me["role"] != "technician" {
		t.Fatalf("me: %d %v", code, me)
	}
	if code := h.do("GET", "/v1/me", "garbage", nil, nil); code != 401 {
		t.Fatalf("bad token: %d", code)
	}

	var tr2 tokenResponse
	if code := h.do("POST", "/v1/auth/refresh", "", refreshRequest{tr.RefreshToken}, &tr2); code != 200 || tr2.RefreshToken == tr.RefreshToken {
		t.Fatalf("refresh: %d", code)
	}
	if code := h.do("POST", "/v1/auth/refresh", "", refreshRequest{tr.RefreshToken}, nil); code != 401 {
		t.Fatalf("replayed refresh: %d", code)
	}
	if code := h.do("POST", "/v1/auth/logout", "", refreshRequest{tr2.RefreshToken}, nil); code != 204 {
		t.Fatalf("logout: %d", code)
	}
	if code := h.do("POST", "/v1/auth/refresh", "", refreshRequest{tr2.RefreshToken}, nil); code != 401 {
		t.Fatalf("refresh after logout: %d", code)
	}

	// Removal from the garage stops refresh.
	tr3 := h.login(a.Email, nil)
	owner := mustAccount(t, h.store, "owner@g.example")
	h.store.GrantMembership(ctx, owner.ID, garage, "owner", nil)
	h.store.RevokeMembership(ctx, a.ID, garage)
	if code := h.do("POST", "/v1/auth/refresh", "", refreshRequest{tr3.RefreshToken}, nil); code != 401 {
		t.Fatalf("refresh after removal: %d", code)
	}
}

func TestHTTPLoginFailuresAndGarageChoice(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	a := mustAccount(t, h.store, "multi@g.example")
	g1, g2 := uuid.New(), uuid.New()
	h.store.GrantMembership(ctx, a.ID, g1, "technician", nil)
	h.store.GrantMembership(ctx, a.ID, g2, "viewer", nil)

	var choice struct {
		Error   string         `json:"error"`
		Garages []garageChoice `json:"garages"`
	}
	if code := h.do("POST", "/v1/auth/login", "", loginRequest{Email: a.Email, Password: "password-" + a.Email}, &choice); code != 409 || choice.Error != "choose_garage" || len(choice.Garages) != 2 {
		t.Fatalf("choice: %d %+v", code, choice)
	}
	if tr := h.login(a.Email, &g2); tr.Role != "viewer" {
		t.Fatalf("chosen garage role = %s", tr.Role)
	}
	stranger := uuid.New()
	if code := h.do("POST", "/v1/auth/login", "", loginRequest{Email: a.Email, Password: "password-" + a.Email, GarageID: &stranger}, nil); code != 403 {
		t.Fatalf("foreign garage: %d", code)
	}

	var e errorBody
	if code := h.do("POST", "/v1/auth/login", "", loginRequest{Email: "nobody@g.example", Password: "whatever-password"}, &e); code != 401 || e.Error != "invalid_credentials" {
		t.Fatalf("unknown email: %d %+v", code, e)
	}
	for i := 0; i < 10; i++ {
		h.do("POST", "/v1/auth/login", "", loginRequest{Email: a.Email, Password: "wrong-password!!"}, nil)
	}
	if code := h.do("POST", "/v1/auth/login", "", loginRequest{Email: a.Email, Password: "password-" + a.Email, GarageID: &g1}, nil); code != 429 {
		t.Fatalf("rate limit: %d", code)
	}

	if code := h.do("POST", "/v1/register", "", registerRequest{Email: "x@g.example", DisplayName: "x", Password: "long-enough-password"}, nil); code != 404 {
		t.Fatalf("registration disabled: %d", code)
	}
	if code := h.do("POST", "/v1/auth/login", "", map[string]any{"email": a.Email, "extra": 1}, nil); code != 400 {
		t.Fatalf("unknown field: %d", code)
	}
}

func TestHTTPRegistration(t *testing.T) {
	h := newHarness(t, Config{AllowRegistration: true})
	var acc Account
	if code := h.do("POST", "/v1/register", "", registerRequest{Email: "New@G.example", DisplayName: "New", Password: "long-enough-password"}, &acc); code != 201 || acc.Email != "new@g.example" {
		t.Fatalf("register: %d %+v", code, acc)
	}
	if code := h.do("POST", "/v1/register", "", registerRequest{Email: "new@g.example", DisplayName: "New", Password: "long-enough-password"}, nil); code != 409 {
		t.Fatalf("duplicate: %d", code)
	}
	if code := h.do("POST", "/v1/register", "", registerRequest{Email: "b@g.example", DisplayName: "B", Password: "short"}, nil); code != 400 {
		t.Fatalf("weak password: %d", code)
	}
}

func TestHTTPMemberManagement(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	garage := uuid.New()
	owner, manager := mustAccount(t, h.store, "owner@g.example"), mustAccount(t, h.store, "manager@g.example")
	tech, newbie := mustAccount(t, h.store, "tech@g.example"), mustAccount(t, h.store, "newbie@g.example")
	h.store.GrantMembership(ctx, owner.ID, garage, "owner", nil)
	h.store.GrantMembership(ctx, manager.ID, garage, "manager", nil)
	h.store.GrantMembership(ctx, tech.ID, garage, "technician", nil)
	base := fmt.Sprintf("/v1/garages/%s/members", garage)

	techTok := h.login(tech.Email, nil).AccessToken
	if code := h.do("GET", base, techTok, nil, nil); code != 403 {
		t.Fatalf("technician listing members: %d", code)
	}
	mgrTok := h.login(manager.Email, nil).AccessToken
	if code := h.do("GET", "/v1/garages/"+uuid.NewString()+"/members", mgrTok, nil, nil); code != 404 {
		t.Fatalf("other garage: %d", code)
	}
	var list struct{ Members []Member }
	if code := h.do("GET", base, mgrTok, nil, &list); code != 200 || len(list.Members) != 3 {
		t.Fatalf("list: %d %+v", code, list)
	}

	// Managers can't grant owner or touch owners.
	if code := h.do("POST", base, mgrTok, memberRequest{Email: newbie.Email, Role: "owner"}, nil); code != 403 {
		t.Fatalf("manager grants owner: %d", code)
	}
	if code := h.do("DELETE", base+"/"+owner.ID.String(), mgrTok, nil, nil); code != 403 {
		t.Fatalf("manager removes owner: %d", code)
	}
	var m Membership
	if code := h.do("POST", base, mgrTok, memberRequest{Email: newbie.Email, Role: "technician"}, &m); code != 201 || m.Role != "technician" {
		t.Fatalf("add: %d %+v", code, m)
	}
	if code := h.do("POST", base, mgrTok, memberRequest{Email: "ghost@g.example", Role: "viewer"}, nil); code != 404 {
		t.Fatalf("unknown email: %d", code)
	}
	if code := h.do("PUT", base+"/"+newbie.ID.String(), mgrTok, memberRequest{Role: "viewer"}, &m); code != 200 || m.Role != "viewer" {
		t.Fatalf("change: %d %+v", code, m)
	}
	if code := h.do("PUT", base+"/"+newbie.ID.String(), mgrTok, memberRequest{Role: "astronaut"}, nil); code != 400 {
		t.Fatalf("unknown role: %d", code)
	}

	// Owner can't remove themselves while they are the only owner.
	ownerTok := h.login(owner.Email, nil).AccessToken
	var e errorBody
	if code := h.do("DELETE", base+"/"+owner.ID.String(), ownerTok, nil, &e); code != 409 || e.Error != "last_owner" {
		t.Fatalf("last owner: %d %+v", code, e)
	}

	// A removed manager's still-valid access token can't manage members.
	if code := h.do("DELETE", base+"/"+manager.ID.String(), ownerTok, nil, nil); code != 204 {
		t.Fatalf("remove manager: %d", code)
	}
	if code := h.do("POST", base, mgrTok, memberRequest{Email: tech.Email, Role: "manager"}, nil); code != 403 {
		t.Fatalf("removed manager still managing: %d", code)
	}
}

func TestHTTPChangePassword(t *testing.T) {
	h := newHarness(t, Config{})
	a := mustAccount(t, h.store, "pw@g.example")
	h.store.GrantMembership(context.Background(), a.ID, uuid.New(), "viewer", nil)
	tr := h.login(a.Email, nil)
	if code := h.do("PUT", "/v1/me/password", tr.AccessToken, passwordRequest{CurrentPassword: "nope-nope-nope", NewPassword: "brand-new-password"}, nil); code != 403 {
		t.Fatalf("wrong current: %d", code)
	}
	if code := h.do("PUT", "/v1/me/password", tr.AccessToken, passwordRequest{CurrentPassword: "password-" + a.Email, NewPassword: "brand-new-password"}, nil); code != 204 {
		t.Fatalf("change: %d", code)
	}
	if code := h.do("POST", "/v1/auth/refresh", "", refreshRequest{tr.RefreshToken}, nil); code != 401 {
		t.Fatalf("old session survived password change: %d", code)
	}
	if code := h.do("POST", "/v1/auth/login", "", loginRequest{Email: a.Email, Password: "brand-new-password"}, nil); code != 200 {
		t.Fatalf("login with new password: %d", code)
	}
}

func TestHTTPInternalBootstrapOwner(t *testing.T) {
	h := newHarness(t, Config{InternalToken: "internal-secret"})
	server, _ := NewServer(Config{Store: h.store, Signer: token.NewSigner(func() ed25519.PrivateKey { _, k, _ := ed25519.GenerateKey(rand.Reader); return k }()), InternalToken: "internal-secret"})
	internal := httptest.NewServer(server.InternalHandler())
	defer internal.Close()
	a := mustAccount(t, h.store, "founder@g.example")
	garage := uuid.New()
	post := func(path, bearer string, body any) int {
		var buf bytes.Buffer
		json.NewEncoder(&buf).Encode(body)
		req, _ := http.NewRequest("POST", internal.URL+path, &buf)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	path := "/internal/v1/garages/" + garage.String() + "/owner"
	if code := post(path, "", ownerRequest{a.Email}); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code := post(path, "wrong", ownerRequest{a.Email}); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	if code := post(path, "internal-secret", ownerRequest{"ghost@g.example"}); code != 404 {
		t.Fatalf("unknown account: %d", code)
	}
	if code := post(path, "internal-secret", ownerRequest{a.Email}); code != 201 {
		t.Fatalf("bootstrap: %d", code)
	}
	if m, err := h.store.Membership(context.Background(), a.ID, garage); err != nil || m.Role != "owner" {
		t.Fatalf("membership: %+v %v", m, err)
	}
	other := mustAccount(t, h.store, "intruder@g.example")
	if code := post(path, "internal-secret", ownerRequest{other.Email}); code != 409 {
		t.Fatalf("takeover of existing garage: %d", code)
	}
	// The internal route is not on the public handler.
	if code := h.do("POST", path, "internal-secret", ownerRequest{a.Email}, nil); code != 404 {
		t.Fatalf("internal route exposed publicly: %d", code)
	}
	// Disabled when no token is configured.
	noToken, _ := NewServer(Config{Store: h.store, Signer: server.signer})
	off := httptest.NewServer(noToken.InternalHandler())
	defer off.Close()
	req, _ := http.NewRequest("POST", off.URL+path, strings.NewReader(`{"email":"x@y.z"}`))
	req.Header.Set("Authorization", "Bearer ")
	resp, _ := http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("empty token accepted: %d", resp.StatusCode)
	}
}
