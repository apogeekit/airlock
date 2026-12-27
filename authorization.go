package airlock

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
)

// Callback pairs the opaque ID used at login with the untouched callback
// query. Pass r.URL.RawQuery so duplicate and malformed fields stay visible.
type Callback struct {
	BrowserID string `json:"-"`
	RawQuery  string `json:"-"`
}

// LoginResult identifies the verified account and its new OAuth session.
// Keep SessionID private. Applications with their own session middleware
// can store it in the server-side session alongside the local user ID.
type LoginResult struct {
	SessionID string `json:"-"`
	Account   Account
}

// Format keeps callback credentials out of formatted logs.
func (Callback) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("Callback{redacted}")) }

// Format keeps the OAuth session ID out of formatted logs.
func (LoginResult) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("LoginResult{redacted}")) }

// StartAuthorization starts a login for handle and the configured scopes.
// Bind browserID to the initiating browser until the callback. Redirect to
// the returned URL only on success.
func (c *oauthClient) StartAuthorization(ctx context.Context, handle, browserID string) (string, error) {
	return c.core.StartAuthorization(ctx, handle, c.scope, browserID)
}

// StartSignup requests account creation at a PDS or entryway HTTPS origin.
// It returns ErrSignupUnsupported if the server does not advertise prompt=create.
// Pass the same browserID to CompleteAuthorization. An existing account can
// also authorize the app, so look up the verified DID before creating a user.
func (c *oauthClient) StartSignup(ctx context.Context, providerOrigin, browserID string) (string, error) {
	return c.core.StartSignup(ctx, providerOrigin, c.scope, browserID)
}

// CompleteAuthorization consumes a pending sign-in or signup and saves the resulting
// OAuth session under a fresh random ID. A failed exchange or save requires
// a new login. The caller controls cookies and the post-login redirect.
func (c *oauthClient) CompleteAuthorization(ctx context.Context, callback Callback) (*LoginResult, error) {
	session, err := c.core.CompleteAuthorization(ctx, callback.RawQuery, callback.BrowserID)
	if err != nil {
		return nil, err
	}
	id := rand.Text()
	if err := c.sessions.Save(ctx, id, session); err != nil {
		var backend *StorageError
		if !errors.As(err, &backend) {
			err = &StorageError{Cause: err}
		}
		return nil, fmt.Errorf("complete authorization: save session: %w", err)
	}
	return &LoginResult{SessionID: id, Account: accountFromSession(session)}, nil
}
