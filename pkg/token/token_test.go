package token

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func claimsAt(now time.Time) Claims {
	return Claims{AccountID: "acc", GarageID: "gar", Role: "technician", Rights: []string{"vehicles.read"},
		IssuedAt: now.Unix(), ExpiresAt: now.Add(15 * time.Minute).Unix(), ID: "jti"}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	key := newKey(t)
	now := time.Unix(1_800_000_000, 0)
	raw, err := NewSigner(key).Sign(claimsAt(now))
	if err != nil {
		t.Fatal(err)
	}
	got, err := NewVerifier(key.Public().(ed25519.PublicKey)).WithClock(func() time.Time { return now }).Verify(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.AccountID != "acc" || got.GarageID != "gar" || !got.Has("vehicles.read") || got.Has("maps.upload") || got.Issuer != Issuer {
		t.Fatalf("claims = %+v", got)
	}
}

func TestVerifyRejects(t *testing.T) {
	key, other := newKey(t), newKey(t)
	now := time.Unix(1_800_000_000, 0)
	pub := key.Public().(ed25519.PublicKey)
	good, _ := NewSigner(key).Sign(claimsAt(now))
	foreign, _ := NewSigner(other).Sign(claimsAt(now))
	parts := strings.Split(good, ".")
	tamperedClaims := claimsAt(now)
	tamperedClaims.Rights = append(tamperedClaims.Rights, "garage.manage")
	forged, _ := NewSigner(other).Sign(tamperedClaims)
	forgedParts := strings.Split(forged, ".")

	cases := map[string]struct {
		raw  string
		at   time.Time
		want error
	}{
		"expired":          {good, now.Add(16 * time.Minute), ErrExpired},
		"future":           {good, now.Add(-time.Minute), ErrNotYetValid},
		"unknown key":      {foreign, now, ErrUnknownKey},
		"swapped payload":  {parts[0] + "." + forgedParts[1] + "." + parts[2], now, ErrBadSignature},
		"two parts":        {parts[0] + "." + parts[1], now, ErrMalformed},
		"garbage":          {"a.b.c", now, ErrMalformed},
		"within leeway ok": {good, now.Add(15*time.Minute + 20*time.Second), nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := NewVerifier(pub).WithClock(func() time.Time { return tc.at }).Verify(tc.raw)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifyRejectsNoneAlg(t *testing.T) {
	key := newKey(t)
	now := time.Unix(1_800_000_000, 0)
	good, _ := NewSigner(key).Sign(claimsAt(now))
	parts := strings.Split(good, ".")
	none := enc([]byte(`{"alg":"none","typ":"JWT","kid":"` + KeyID(key.Public().(ed25519.PublicKey)) + `"}`))
	_, err := NewVerifier(key.Public().(ed25519.PublicKey)).WithClock(func() time.Time { return now }).Verify(none + "." + parts[1] + ".")
	if !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v", err)
	}
}

func TestJWKSRoundTrip(t *testing.T) {
	key := newKey(t)
	pub := key.Public().(ed25519.PublicKey)
	keys, err := JWKS{Keys: []JWK{PublicJWK(pub), {Kty: "RSA"}}}.PublicKeys()
	if err != nil || len(keys) != 1 || !keys[0].Equal(pub) {
		t.Fatalf("keys = %v err = %v", keys, err)
	}
}
