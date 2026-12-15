package model

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const pendingTransactionLifetime = 10 * time.Minute

// AuthorizationTransaction must be bound to the initiating browser session.
type AuthorizationTransaction struct {
	AuthorizationContext AuthorizationContext
	ClientID             string
	ClientSigningKeyID   string // The client assertion's kid, not the session's DPoP key.
	RedirectURI          string
	Scope                string
	PKCE                 PKCE
	State                string
	ExpiresAt            time.Time

	// Keep session-specific DPoP state out of ordinary JSON.
	dpopKey    *ecdsa.PrivateKey
	dpopNonces *DPoPNonceStore
}

// NewAuthorizationTransaction uses the client's first redirect URI and only
// accepts scopes declared in its metadata.
func NewAuthorizationTransaction(authorization *AuthorizationContext, client *ClientMetadata, scope string) (*AuthorizationTransaction, error) {
	if authorization == nil {
		return nil, errors.New("authorization transaction: authorization context is required")
	}
	if client == nil || client.ClientID == "" {
		return nil, errors.New("authorization transaction: client metadata with a client ID is required")
	}
	if len(client.RedirectURIs) == 0 || client.RedirectURIs[0] == "" {
		return nil, errors.New("authorization transaction: client metadata must specify a redirect URI")
	}
	if err := validateClientScope(scope); err != nil {
		return nil, fmt.Errorf("authorization transaction: %w", err)
	}
	declaredScopes := strings.Split(client.Scope, " ")
	for _, token := range strings.Split(scope, " ") {
		if !slices.Contains(declaredScopes, token) {
			return nil, fmt.Errorf("authorization transaction: requested scope %q is not declared in client metadata", token)
		}
	}

	pkce, err := GeneratePKCE()
	if err != nil {
		return nil, fmt.Errorf("authorization transaction: generate PKCE: %w", err)
	}
	state, err := GenerateState()
	if err != nil {
		return nil, fmt.Errorf("authorization transaction: generate state: %w", err)
	}
	dpopKey, err := GenerateDPoPKey()
	if err != nil {
		return nil, fmt.Errorf("authorization transaction: generate DPoP key: %w", err)
	}
	// During rotation the JWKS can contain several keys in no particular
	// order. In that case the first client assertion selects the key.
	var signingKeyID string
	if len(client.JWKS.Keys) == 1 {
		signingKeyID = client.JWKS.Keys[0].Kid
	}
	return &AuthorizationTransaction{
		AuthorizationContext: *authorization,
		ClientID:             client.ClientID,
		ClientSigningKeyID:   signingKeyID,
		RedirectURI:          client.RedirectURIs[0],
		Scope:                scope,
		PKCE:                 pkce,
		State:                state,
		ExpiresAt:            time.Now().Add(pendingTransactionLifetime),
		dpopKey:              dpopKey,
		dpopNonces:           &DPoPNonceStore{},
	}, nil
}

func (t *AuthorizationTransaction) DPoPKey() *ecdsa.PrivateKey {
	return t.dpopKey
}

// DPoPNonces returns the nonce store associated with this transaction's DPoP key.
func (t *AuthorizationTransaction) DPoPNonces() *DPoPNonceStore {
	return t.dpopNonces
}

// IsExpired returns true from the deadline onward.
func (t AuthorizationTransaction) IsExpired(now time.Time) bool {
	return !now.Before(t.ExpiresAt)
}
