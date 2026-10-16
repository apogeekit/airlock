// Package atproto adapts Indigo's AT Protocol OAuth client for installation setup.
package atproto

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/google/uuid"
)

var (
	ErrInvalidHandle = errors.New("a valid AT Protocol handle is required")
	ErrLoginNotFound = errors.New("pending login not found or expired")
)

// StorageError distinguishes local persistence failures from rejected callbacks.
type StorageError struct{ Cause error }

func (e *StorageError) Error() string { return "OAuth storage: " + e.Cause.Error() }
func (e *StorageError) Unwrap() error { return e.Cause }

type StoreFactory func(uuid.UUID) oauth.ClientAuthStore

type OAuthClient struct {
	app    *oauth.ClientApp
	stores StoreFactory
}

func NewOAuthClient(baseURL string, stores StoreFactory) (*OAuthClient, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "127.0.0.1")) {
		return nil, errors.New("BACKEND_BASE_URL must be an HTTPS origin (or http://127.0.0.1 with an optional port for development)")
	}
	baseURL = strings.TrimSuffix(baseURL, "/")
	scopes := []string{"atproto"}
	cfg := oauth.NewPublicConfig(baseURL+"/oauth/client-metadata.json", baseURL+"/oauth/callback", scopes)
	if u.Scheme == "http" {
		cfg = oauth.NewLocalhostConfig(baseURL+"/oauth/callback", scopes)
	}
	return &OAuthClient{app: oauth.NewClientApp(&cfg, nil), stores: stores}, nil
}

func (c *OAuthClient) ClientMetadata() oauth.ClientMetadata {
	return c.app.Config.ClientMetadata()
}

func (c *OAuthClient) Login(ctx context.Context, installationID uuid.UUID, handle string) (string, error) {
	h, err := syntax.ParseHandle(handle)
	if err != nil {
		return "", ErrInvalidHandle
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	store := &checkedStore{ClientAuthStore: c.stores(installationID)}
	app := *c.app // Per-operation store; the shared client remains safe for concurrent requests.
	app.Store = store
	redirect, err := app.StartAuthFlow(ctx, h.Normalize().String())
	if err != nil {
		return "", err
	}
	// Indigo ignores SaveAuthRequestInfo errors; check before redirecting.
	if store.saveError != nil {
		return "", store.saveError
	}
	return redirect, nil
}

func (c *OAuthClient) Callback(ctx context.Context, installationID uuid.UUID, params url.Values) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	app := *c.app
	app.Store = &checkedStore{ClientAuthStore: c.stores(installationID)}
	session, err := app.ProcessCallback(ctx, params)
	if err != nil {
		return "", err
	}
	return session.AccountDID.String(), nil
}

type checkedStore struct {
	oauth.ClientAuthStore
	saveError error
}

func (s *checkedStore) SaveAuthRequestInfo(ctx context.Context, info oauth.AuthRequestData) error {
	s.saveError = s.ClientAuthStore.SaveAuthRequestInfo(ctx, info)
	return s.saveError
}

func (s *checkedStore) SaveSession(ctx context.Context, session oauth.ClientSessionData) error {
	if session.AccessToken == "" || !slices.Contains(session.Scopes, "atproto") {
		return errors.New("authorization server returned an invalid OAuth session")
	}
	return s.ClientAuthStore.SaveSession(ctx, session)
}
