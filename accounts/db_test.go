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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/freebeamer/accounts/pkg/token"
	"github.com/freebeamer/auth/auth"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Database tests need a PostgreSQL the tests may create and drop
// schemas in, e.g.
//
//	FREEBEAMER_ACCOUNTS_TEST_DATABASE_URL=postgres://test:test@127.0.0.1:5432/accounts_test?sslmode=disable go test ./...
//
// Each test gets its own schema, dropped afterwards. Sign-in goes
// through the real auth service (freebeamer/auth), run in-process on a
// temporary SQLite file.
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

// authService is a real freebeamer-auth, in-process.
type authService struct {
	t     *testing.T
	store *auth.SQLiteStore
	srv   *httptest.Server
}

func newAuthService(t *testing.T, sessionTTL time.Duration) *authService {
	t.Helper()
	store, err := auth.NewSQLiteStore(filepath.Join(t.TempDir(), "auth.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(auth.NewServer("", auth.Config{Store: store, SessionTTL: sessionTTL}).Handler())
	t.Cleanup(func() { srv.Close(); store.Close() })
	return &authService{t: t, store: store, srv: srv}
}

// tuner creates an auth account and returns its tuner ID.
func (a *authService) tuner(username string) uuid.UUID {
	a.t.Helper()
	id := uuid.New()
	if _, err := auth.CreateTunerWithPassword(context.Background(), a.store, id.String(), username, "password-"+username); err != nil {
		a.t.Fatal(err)
	}
	return id
}

// login signs in at auth and returns the session token.
func (a *authService) login(username string) string {
	a.t.Helper()
	var out struct {
		SessionToken string `json:"session_token"`
	}
	body, _ := json.Marshal(map[string]string{"username": username, "password": "password-" + username})
	resp, err := http.Post(a.srv.URL+"/v1/login", "application/json", bytes.NewReader(body))
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 200 || out.SessionToken == "" {
		a.t.Fatalf("auth login %s: %d", username, resp.StatusCode)
	}
	return out.SessionToken
}

func TestStoreAccounts(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id := uuid.New()

	a, err := s.SeenAccount(ctx, id, "shop1")
	if err != nil || a.ID != id || a.Username != "shop1" || a.LastSeenAt == nil {
		t.Fatalf("first sign-in: %+v %v", a, err)
	}
	if got, err := s.AccountByUsername(ctx, "shop1"); err != nil || got.ID != id {
		t.Fatalf("by username: %+v %v", got, err)
	}
	if _, err := s.AccountByUsername(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown username: %v", err)
	}
	// A username that moved to another tuner is cleared from the old one.
	other := uuid.New()
	if _, err := s.SeenAccount(ctx, other, "shop1"); err != nil {
		t.Fatal(err)
	}
	if old, _ := s.AccountByID(ctx, id); old.Username != "" {
		t.Fatalf("stale username kept: %+v", old)
	}

	pending := uuid.New()
	if err := s.CreatePendingAccount(ctx, pending); err != nil {
		t.Fatal(err)
	}
	if err := s.CreatePendingAccount(ctx, pending); err != nil {
		t.Fatalf("pending account is not idempotent: %v", err)
	}
	if p, err := s.AccountByID(ctx, pending); err != nil || p.Username != "" || p.LastSeenAt != nil {
		t.Fatalf("pending: %+v %v", p, err)
	}
	if signed, _ := s.SeenAccount(ctx, pending, "late"); signed.Username != "late" {
		t.Fatalf("pending account signing in: %+v", signed)
	}
}

func TestStoreMembershipsAndOwners(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	owner, _ := s.SeenAccount(ctx, uuid.New(), "owner")
	tech, _ := s.SeenAccount(ctx, uuid.New(), "tech")
	garage := uuid.New()

	if _, err := s.BootstrapOwner(ctx, owner.ID, garage); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BootstrapOwner(ctx, tech.ID, garage); !errors.Is(err, ErrGarageHasMembers) {
		t.Fatalf("second bootstrap: %v", err)
	}
	if err := s.GrantMembership(ctx, tech.ID, garage, "astronaut", nil); !errors.Is(err, ErrUnknownRole) {
		t.Fatalf("unknown role: %v", err)
	}
	if err := s.GrantMembership(ctx, uuid.New(), garage, "viewer", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown account: %v", err)
	}
	if err := s.GrantMembership(ctx, tech.ID, garage, "technician", &owner.ID); err != nil {
		t.Fatal(err)
	}
	m, err := s.Membership(ctx, tech.ID, garage)
	if err != nil || m.Role != "technician" || !(token.Claims{Rights: m.Rights}).Has("live.record") || (token.Claims{Rights: m.Rights}).Has("members.manage") {
		t.Fatalf("membership = %+v %v", m, err)
	}

	if err := s.GrantMembership(ctx, owner.ID, garage, "manager", nil); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("demote last owner: %v", err)
	}
	if err := s.RevokeMembership(ctx, owner.ID, garage); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("remove last owner: %v", err)
	}
	if err := s.GrantMembership(ctx, tech.ID, garage, "owner", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.GrantMembership(ctx, owner.ID, garage, "manager", nil); err != nil {
		t.Fatalf("demote with a co-owner: %v", err)
	}

	if err := s.RevokeMembership(ctx, owner.ID, garage); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.Memberships(ctx, owner.ID); len(list) != 0 {
		t.Fatalf("revoked membership still listed: %+v", list)
	}
	if err := s.GrantMembership(ctx, owner.ID, garage, "viewer", nil); err != nil {
		t.Fatalf("re-grant: %v", err)
	}
	members, _ := s.ListMembers(ctx, garage)
	if len(members) != 2 || members[0].Username != "owner" || members[1].Username != "tech" {
		t.Fatalf("members = %+v", members)
	}
}

// ---- HTTP ----

type harness struct {
	t     *testing.T
	store *Store
	auth  *authService
	srv   *httptest.Server
	app   *Server
}

func newHarness(t *testing.T, sessionTTL time.Duration) *harness {
	t.Helper()
	s := testStore(t)
	a := newAuthService(t, sessionTTL)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	app, err := NewServer(Config{Store: s, Auth: NewAuthClient(a.srv.URL), Signer: token.NewSigner(key), InternalToken: "internal-secret"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(app.Handler())
	t.Cleanup(srv.Close)
	return &harness{t: t, store: s, auth: a, srv: srv, app: app}
}

func do(t *testing.T, base, method, path, bearer string, body any, out any) int {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(method, base+path, &buf)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil {
		json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

// signIn logs in at auth and exchanges the session here.
func (h *harness) signIn(username string, garage *uuid.UUID) tokenResponse {
	h.t.Helper()
	var tr tokenResponse
	if code := do(h.t, h.srv.URL, "POST", "/v1/tokens", h.auth.login(username), exchangeRequest{GarageID: garage}, &tr); code != 200 {
		h.t.Fatalf("exchange for %s: %d", username, code)
	}
	return tr
}

func TestHTTPExchange(t *testing.T) {
	h := newHarness(t, 5*time.Minute)
	ctx := context.Background()
	id := h.auth.tuner("shop1")
	u := h.srv.URL

	var e errorBody
	if code := do(t, u, "POST", "/v1/tokens", "", nil, &e); code != 401 {
		t.Fatalf("no session: %d", code)
	}
	if code := do(t, u, "POST", "/v1/tokens", "not-a-session", nil, &e); code != 401 || e.Error != "invalid_session" {
		t.Fatalf("bad session: %d %+v", code, e)
	}
	session := h.auth.login("shop1")
	if code := do(t, u, "POST", "/v1/tokens", session, nil, &e); code != 403 || e.Error != "no_garage" {
		t.Fatalf("no membership: %d %+v", code, e)
	}
	// The first exchange created the account with the auth username.
	if a, err := h.store.AccountByID(ctx, id); err != nil || a.Username != "shop1" {
		t.Fatalf("account after first sign-in: %+v %v", a, err)
	}

	g1, g2 := uuid.New(), uuid.New()
	h.store.BootstrapOwner(ctx, id, g1)
	var tr tokenResponse
	if code := do(t, u, "POST", "/v1/tokens", session, nil, &tr); code != 200 || tr.GarageID != g1 || tr.Role != "owner" || tr.Account.Username != "shop1" {
		t.Fatalf("exchange: %d %+v", code, tr)
	}
	// Never outlives the 5-minute auth session.
	if tr.ExpiresIn > 300 || tr.ExpiresIn < 290 {
		t.Fatalf("expires_in = %d, want capped at the auth session (300)", tr.ExpiresIn)
	}
	var jwks token.JWKS
	do(t, u, "GET", "/.well-known/jwks.json", "", nil, &jwks)
	keys, _ := jwks.PublicKeys()
	claims, err := token.NewVerifier(keys...).Verify(tr.AccessToken)
	if err != nil || claims.AccountID != id.String() || claims.Name != "shop1" || claims.GarageID != g1.String() || !claims.Has("garage.manage") {
		t.Fatalf("claims = %+v %v", claims, err)
	}
	var me map[string]any
	if code := do(t, u, "GET", "/v1/me", tr.AccessToken, nil, &me); code != 200 || me["role"] != "owner" {
		t.Fatalf("me: %d %v", code, me)
	}
	if code := do(t, u, "GET", "/v1/me", session, nil, nil); code != 401 {
		t.Fatalf("auth session accepted as access token: %d", code)
	}

	h.store.CreatePendingAccount(ctx, id)
	h.store.GrantMembership(ctx, id, g2, "viewer", nil)
	var choice struct {
		Error   string         `json:"error"`
		Garages []garageChoice `json:"garages"`
	}
	if code := do(t, u, "POST", "/v1/tokens", session, nil, &choice); code != 409 || choice.Error != "choose_garage" || len(choice.Garages) != 2 {
		t.Fatalf("choice: %d %+v", code, choice)
	}
	if code := do(t, u, "POST", "/v1/tokens", session, exchangeRequest{GarageID: &g2}, &tr); code != 200 || tr.Role != "viewer" {
		t.Fatalf("chosen garage: %d %+v", code, tr)
	}
	stranger := uuid.New()
	if code := do(t, u, "POST", "/v1/tokens", session, exchangeRequest{GarageID: &stranger}, nil); code != 403 {
		t.Fatalf("foreign garage: %d", code)
	}
	if code := do(t, u, "POST", "/v1/tokens", session, map[string]any{"garage": "x"}, nil); code != 400 {
		t.Fatalf("unknown field: %d", code)
	}

	// Logging out at auth stops new tokens.
	if code := do(t, h.auth.srv.URL, "POST", "/v1/logout", session, nil, nil); code != 204 {
		t.Fatalf("auth logout: %d", code)
	}
	if code := do(t, u, "POST", "/v1/tokens", session, exchangeRequest{GarageID: &g1}, nil); code != 401 {
		t.Fatalf("exchange after logout: %d", code)
	}
	// So does revoking the tuner at auth.
	session = h.auth.login("shop1")
	h.auth.store.RevokeTuner(ctx, id.String())
	if code := do(t, u, "POST", "/v1/tokens", session, exchangeRequest{GarageID: &g1}, nil); code != 401 {
		t.Fatalf("exchange after tuner revoked: %d", code)
	}
}

func TestHTTPExchangeAuthDown(t *testing.T) {
	h := newHarness(t, time.Hour)
	h.auth.srv.Close()
	var e errorBody
	if code := do(t, h.srv.URL, "POST", "/v1/tokens", "some-session", nil, &e); code != 503 || e.Error != "auth_unavailable" {
		t.Fatalf("auth down: %d %+v", code, e)
	}
}

func TestHTTPMemberManagement(t *testing.T) {
	h := newHarness(t, time.Hour)
	ctx := context.Background()
	garage := uuid.New()
	owner, manager, tech := h.auth.tuner("owner"), h.auth.tuner("manager"), h.auth.tuner("tech")
	newbie := h.auth.tuner("newbie")
	h.store.BootstrapOwner(ctx, owner, garage)
	for id, role := range map[uuid.UUID]string{manager: "manager", tech: "technician"} {
		h.store.CreatePendingAccount(ctx, id)
		h.store.GrantMembership(ctx, id, garage, role, nil)
	}
	base := fmt.Sprintf("/v1/garages/%s/members", garage)
	u := h.srv.URL

	techTok := h.signIn("tech", nil).AccessToken
	if code := do(t, u, "GET", base, techTok, nil, nil); code != 403 {
		t.Fatalf("technician listing members: %d", code)
	}
	mgrTok := h.signIn("manager", nil).AccessToken
	if code := do(t, u, "GET", "/v1/garages/"+uuid.NewString()+"/members", mgrTok, nil, nil); code != 404 {
		t.Fatalf("other garage: %d", code)
	}

	// newbie hasn't signed in yet: unknown by username, fine by tuner ID.
	var e errorBody
	if code := do(t, u, "POST", base, mgrTok, memberRequest{Username: "newbie", Role: "technician"}, &e); code != 404 || e.Error != "account_not_found" {
		t.Fatalf("not yet signed in: %d %+v", code, e)
	}
	if code := do(t, u, "POST", base, mgrTok, memberRequest{Username: "newbie", AccountID: &newbie, Role: "viewer"}, nil); code != 400 {
		t.Fatalf("both fields: %d", code)
	}
	if code := do(t, u, "POST", base, mgrTok, memberRequest{AccountID: &newbie, Role: "owner"}, nil); code != 403 {
		t.Fatalf("manager grants owner: %d", code)
	}
	var m Membership
	if code := do(t, u, "POST", base, mgrTok, memberRequest{AccountID: &newbie, Role: "technician"}, &m); code != 201 || m.Role != "technician" {
		t.Fatalf("add by tuner id: %d %+v", code, m)
	}
	if tr := h.signIn("newbie", nil); tr.Role != "technician" {
		t.Fatalf("newbie's first sign-in: %+v", tr)
	}
	if code := do(t, u, "PUT", base+"/"+newbie.String(), mgrTok, memberRequest{Role: "viewer"}, &m); code != 200 || m.Role != "viewer" {
		t.Fatalf("change: %d %+v", code, m)
	}
	if code := do(t, u, "DELETE", base+"/"+owner.String(), mgrTok, nil, nil); code != 403 {
		t.Fatalf("manager removes owner: %d", code)
	}
	var list struct{ Members []Member }
	if code := do(t, u, "GET", base, mgrTok, nil, &list); code != 200 || len(list.Members) != 4 {
		t.Fatalf("list: %d %+v", code, list)
	}

	ownerTok := h.signIn("owner", nil).AccessToken
	if code := do(t, u, "DELETE", base+"/"+owner.String(), ownerTok, nil, &e); code != 409 || e.Error != "last_owner" {
		t.Fatalf("last owner: %d %+v", code, e)
	}
	// A removed manager's still-valid access token can't manage members,
	// and they can't get a new one.
	if code := do(t, u, "DELETE", base+"/"+manager.String(), ownerTok, nil, nil); code != 204 {
		t.Fatalf("remove manager: %d", code)
	}
	if code := do(t, u, "POST", base, mgrTok, memberRequest{Username: "tech", Role: "manager"}, nil); code != 403 {
		t.Fatalf("removed manager still managing: %d", code)
	}
	if code := do(t, u, "POST", "/v1/tokens", h.auth.login("manager"), nil, nil); code != 403 {
		t.Fatalf("removed manager got a token: %d", code)
	}
}

func TestHTTPInternalBootstrapOwner(t *testing.T) {
	h := newHarness(t, time.Hour)
	internal := httptest.NewServer(h.app.InternalHandler())
	defer internal.Close()
	founder := h.auth.tuner("founder")
	garage := uuid.New()
	path := "/internal/v1/garages/" + garage.String() + "/owner"
	iu := internal.URL

	if code := do(t, iu, "POST", path, "", ownerRequest{founder}, nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code := do(t, iu, "POST", path, "wrong", ownerRequest{founder}, nil); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	if code := do(t, iu, "POST", path, "internal-secret", map[string]string{}, nil); code != 400 {
		t.Fatalf("missing account: %d", code)
	}
	// The founder hasn't signed in yet; that's fine.
	if code := do(t, iu, "POST", path, "internal-secret", ownerRequest{founder}, nil); code != 201 {
		t.Fatalf("bootstrap: %d", code)
	}
	if tr := h.signIn("founder", nil); tr.GarageID != garage || tr.Role != "owner" {
		t.Fatalf("founder signs in: %+v", tr)
	}
	if code := do(t, iu, "POST", path, "internal-secret", ownerRequest{h.auth.tuner("intruder")}, nil); code != 409 {
		t.Fatalf("takeover of existing garage: %d", code)
	}
	if code := do(t, h.srv.URL, "POST", path, "internal-secret", ownerRequest{founder}, nil); code != 404 {
		t.Fatalf("internal route exposed publicly: %d", code)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	noToken, _ := NewServer(Config{Store: h.store, Auth: NewAuthClient(h.auth.srv.URL), Signer: token.NewSigner(key)})
	off := httptest.NewServer(noToken.InternalHandler())
	defer off.Close()
	if code := do(t, off.URL, "POST", path, "", ownerRequest{founder}, nil); code != 401 {
		t.Fatalf("internal API without a configured token: %d", code)
	}
}
