// Package token issues and verifies FreeBeamer access tokens: compact
// JWS (RFC 7515) JWTs signed with Ed25519 ("EdDSA", RFC 8037).
//
// The accounts service signs them. The garage and vehicles services
// verify them locally with the public keys accounts publishes at
// /.well-known/jwks.json, so they never call accounts per request.
package token

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Issuer is the iss claim every FreeBeamer access token carries.
const Issuer = "freebeamer-accounts"

var (
	ErrMalformed    = errors.New("token: malformed")
	ErrUnknownKey   = errors.New("token: unknown signing key")
	ErrBadSignature = errors.New("token: bad signature")
	ErrExpired      = errors.New("token: expired")
	ErrNotYetValid  = errors.New("token: not yet valid")
	ErrWrongIssuer  = errors.New("token: wrong issuer")
)

// Claims is the payload of an access token. Rights are those of the
// account's membership in GarageID at the time the token was issued.
type Claims struct {
	Issuer    string   `json:"iss"`
	AccountID string   `json:"sub"`
	Name      string   `json:"name"`
	GarageID  string   `json:"garage"`
	Role      string   `json:"role"`
	Rights    []string `json:"rights"`
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`
	ID        string   `json:"jti"`
}

// Has reports whether the claims grant right.
func (c Claims) Has(right string) bool { return slices.Contains(c.Rights, right) }

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// KeyID derives a stable key ID from a public key: the first 12 bytes
// of its SHA-256, base64url-encoded.
func KeyID(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

// Signer signs access tokens with one Ed25519 private key.
type Signer struct {
	key ed25519.PrivateKey
	kid string
}

func NewSigner(key ed25519.PrivateKey) *Signer {
	return &Signer{key: key, kid: KeyID(key.Public().(ed25519.PublicKey))}
}

func (s *Signer) KeyID() string             { return s.kid }
func (s *Signer) Public() ed25519.PublicKey { return s.key.Public().(ed25519.PublicKey) }

// Sign fills in Issuer and returns the compact serialization.
func (s *Signer) Sign(claims Claims) (string, error) {
	claims.Issuer = Issuer
	h, err := json.Marshal(header{Alg: "EdDSA", Typ: "JWT", Kid: s.kid})
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := enc(h) + "." + enc(p)
	return input + "." + enc(ed25519.Sign(s.key, []byte(input))), nil
}

// Verifier checks tokens against a set of trusted public keys.
type Verifier struct {
	keys   map[string]ed25519.PublicKey
	now    func() time.Time
	leeway time.Duration
}

// NewVerifier trusts the given public keys. Leeway allows for small
// clock differences between services (30 seconds).
func NewVerifier(keys ...ed25519.PublicKey) *Verifier {
	v := &Verifier{keys: map[string]ed25519.PublicKey{}, now: time.Now, leeway: 30 * time.Second}
	for _, k := range keys {
		v.keys[KeyID(k)] = k
	}
	return v
}

// WithClock replaces the verifier's clock; for tests.
func (v *Verifier) WithClock(now func() time.Time) *Verifier { v.now = now; return v }

func (v *Verifier) Verify(raw string) (Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Claims{}, ErrMalformed
	}
	var h header
	if err := decodeJSON(parts[0], &h); err != nil {
		return Claims{}, ErrMalformed
	}
	if h.Alg != "EdDSA" {
		return Claims{}, fmt.Errorf("%w: alg %q", ErrMalformed, h.Alg)
	}
	key, ok := v.keys[h.Kid]
	if !ok {
		return Claims{}, ErrUnknownKey
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, ErrMalformed
	}
	if !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return Claims{}, ErrBadSignature
	}
	var c Claims
	if err := decodeJSON(parts[1], &c); err != nil {
		return Claims{}, ErrMalformed
	}
	if c.Issuer != Issuer {
		return Claims{}, ErrWrongIssuer
	}
	now := v.now()
	if now.After(time.Unix(c.ExpiresAt, 0).Add(v.leeway)) {
		return Claims{}, ErrExpired
	}
	if now.Add(v.leeway).Before(time.Unix(c.IssuedAt, 0)) {
		return Claims{}, ErrNotYetValid
	}
	if c.AccountID == "" || c.GarageID == "" {
		return Claims{}, ErrMalformed
	}
	return c, nil
}

// JWK is one Ed25519 public key in RFC 8037 form.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

// JWKS is the document served at /.well-known/jwks.json.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

func PublicJWK(public ed25519.PublicKey) JWK {
	return JWK{Kty: "OKP", Crv: "Ed25519", X: enc(public), Kid: KeyID(public), Alg: "EdDSA", Use: "sig"}
}

// Keys returns the Ed25519 keys in a JWKS, ignoring other key types.
func (s JWKS) PublicKeys() ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, k := range s.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("token: bad JWK %q", k.Kid)
		}
		out = append(out, ed25519.PublicKey(raw))
	}
	return out, nil
}

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func decodeJSON(part string, into any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}
