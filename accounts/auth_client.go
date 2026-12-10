package accounts

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"encoding/json"

	"github.com/google/uuid"
)

var (
	// ErrUnauthenticated: auth rejected the session (unknown, expired,
	// logged out, or the tuner was revoked).
	ErrUnauthenticated = errors.New("accounts: auth session rejected")
	// ErrAuthUnavailable: auth couldn't be asked; the caller should retry.
	ErrAuthUnavailable = errors.New("accounts: auth service unavailable")
)

// Identity is who an auth session belongs to.
type Identity struct {
	TunerID   uuid.UUID
	Username  string
	ExpiresAt time.Time
}

// Authenticator resolves an auth session token to an identity.
type Authenticator interface {
	Introspect(ctx context.Context, sessionToken string) (Identity, error)
}

// AuthClient calls freebeamer-auth's POST /v1/introspect.
type AuthClient struct {
	BaseURL string
	Client  *http.Client
}

func NewAuthClient(baseURL string) *AuthClient {
	return &AuthClient{BaseURL: strings.TrimRight(baseURL, "/"), Client: &http.Client{Timeout: 5 * time.Second}}
}

func (c *AuthClient) Introspect(ctx context.Context, sessionToken string) (Identity, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/introspect", nil)
	if err != nil {
		return Identity{}, err
	}
	req.Header.Set("Authorization", "Bearer "+sessionToken)
	resp, err := c.Client.Do(req)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrAuthUnavailable, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return Identity{}, ErrUnauthenticated
	case resp.StatusCode != http.StatusOK:
		return Identity{}, fmt.Errorf("%w: HTTP %d", ErrAuthUnavailable, resp.StatusCode)
	}
	var body struct {
		TunerID   string    `json:"tuner_id"`
		Username  string    `json:"username"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body); err != nil {
		return Identity{}, fmt.Errorf("%w: bad introspection response: %v", ErrAuthUnavailable, err)
	}
	id, err := uuid.Parse(body.TunerID)
	if err != nil || strings.TrimSpace(body.Username) == "" {
		return Identity{}, fmt.Errorf("%w: bad introspection response", ErrAuthUnavailable)
	}
	return Identity{TunerID: id, Username: body.Username, ExpiresAt: body.ExpiresAt}, nil
}
