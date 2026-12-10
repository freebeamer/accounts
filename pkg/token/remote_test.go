package token

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestRemoteVerifier(t *testing.T) {
	first, second := newKey(t), newKey(t)
	var published atomic.Value
	published.Store([]ed25519.PrivateKey{first})
	var fetches, fail atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		if fail.Load() == 1 {
			http.Error(w, "down", 503)
			return
		}
		var set JWKS
		for _, k := range published.Load().([]ed25519.PrivateKey) {
			set.Keys = append(set.Keys, PublicJWK(k.Public().(ed25519.PublicKey)))
		}
		json.NewEncoder(w).Encode(set)
	}))
	defer srv.Close()

	clock := time.Unix(1_800_000_000, 0)
	rv := NewRemoteVerifier(srv.URL)
	rv.now = func() time.Time { return clock }
	ctx := context.Background()
	sign := func(k ed25519.PrivateKey) string {
		raw, _ := NewSigner(k).Sign(claimsAt(clock))
		return raw
	}

	if _, err := rv.Verify(ctx, sign(first)); err != nil || fetches.Load() != 1 {
		t.Fatalf("first: %v fetches=%d", err, fetches.Load())
	}
	rv.Verify(ctx, sign(first))
	if fetches.Load() != 1 {
		t.Fatal("keys not cached")
	}

	// Unknown key: rate-limited refresh, then picked up after rotation.
	published.Store([]ed25519.PrivateKey{first, second})
	if _, err := rv.Verify(ctx, sign(second)); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("within min interval: %v", err)
	}
	clock = clock.Add(31 * time.Second)
	if _, err := rv.Verify(ctx, sign(second)); err != nil {
		t.Fatalf("after rotation: %v", err)
	}

	// Outage keeps the old keys working.
	fail.Store(1)
	clock = clock.Add(11 * time.Minute)
	if _, err := rv.Verify(ctx, sign(first)); err != nil {
		t.Fatalf("during outage: %v", err)
	}

	// Removed key stops verifying after the next refresh.
	fail.Store(0)
	published.Store([]ed25519.PrivateKey{second})
	clock = clock.Add(11 * time.Minute)
	if _, err := rv.Verify(ctx, sign(first)); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("removed key: %v", err)
	}
}

func TestRemoteVerifierNoKeysYet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "down", 503) }))
	defer srv.Close()
	if _, err := NewRemoteVerifier(srv.URL).Verify(context.Background(), "a.b.c"); err == nil {
		t.Fatal("verified with no keys")
	}
}
