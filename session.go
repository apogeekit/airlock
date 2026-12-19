package airlock

import (
	"context"

	"github.com/apogeekit/airlock/storage"
)

// Account contains the verified identity and granted permissions. Use DID
// as the stable account identifier. Handles can change after sign-in.
type Account struct {
	DID    string `json:"did"`
	Handle string `json:"handle"`
	PDS    string `json:"pds"`
	Scope  string `json:"scope"`
}

func accountFromSession(s *storage.Session) Account {
	identity := s.AuthorizationContext.Identity
	return Account{DID: identity.DID, Handle: identity.Handle.String(), PDS: identity.PDS, Scope: s.Scope}
}

// GetSession returns an account snapshot after any required token refresh.
// The handle and PDS come from the identity verified at sign-in.
func (c *oauthClient) GetSession(ctx context.Context, sessionID string) (*Account, error) {
	session, err := c.core.GetSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	account := accountFromSession(session)
	return &account, nil
}

// DeleteSession deletes a local OAuth session. It leaves other logins and
// the authorization server's grant intact. Clear the app's reference too.
func (c *oauthClient) DeleteSession(ctx context.Context, sessionID string) error {
	return c.core.DeleteSession(ctx, sessionID)
}
