package token

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// RemoteVerifier verifies tokens with the keys the accounts service
// publishes at its JWKS URL. It fetches them on first use, again when a
// token names a key it doesn't know (key rotation), and at least every
// MaxAge (key removal). Fetches are at most one per MinInterval, so
// tokens with made-up key IDs can't make it hammer accounts.
type RemoteVerifier struct {
	URL         string
	Client      *http.Client
	MinInterval time.Duration
	MaxAge      time.Duration

	mu        sync.Mutex
	verifier  *Verifier
	fetchedAt time.Time
	triedAt   time.Time
	now       func() time.Time
}

func NewRemoteVerifier(jwksURL string) *RemoteVerifier {
	return &RemoteVerifier{
		URL: jwksURL, Client: &http.Client{Timeout: 5 * time.Second},
		MinInterval: 30 * time.Second, MaxAge: 10 * time.Minute, now: time.Now,
	}
}

func (r *RemoteVerifier) Verify(ctx context.Context, raw string) (Claims, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.verifier == nil || r.now().Sub(r.fetchedAt) >= r.MaxAge {
		if err := r.refresh(ctx); err != nil && r.verifier == nil {
			return Claims{}, err
		}
	}
	claims, err := r.verifier.Verify(raw)
	if errors.Is(err, ErrUnknownKey) && r.refresh(ctx) == nil {
		claims, err = r.verifier.Verify(raw)
	}
	return claims, err
}

// refresh is called with mu held. On failure the previous keys stay in
// use, so a short accounts outage doesn't log everyone out.
func (r *RemoteVerifier) refresh(ctx context.Context) error {
	if !r.triedAt.IsZero() && r.now().Sub(r.triedAt) < r.MinInterval {
		return errors.New("token: key refresh rate-limited")
	}
	r.triedAt = r.now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		return err
	}
	resp, err := r.Client.Do(req)
	if err != nil {
		return fmt.Errorf("token: fetch keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("token: fetch keys: HTTP %d", resp.StatusCode)
	}
	var set JWKS
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&set); err != nil {
		return fmt.Errorf("token: fetch keys: %w", err)
	}
	keys, err := set.PublicKeys()
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return errors.New("token: accounts published no Ed25519 keys")
	}
	r.verifier = NewVerifier(keys...).WithClock(r.now)
	r.fetchedAt = r.now()
	return nil
}
