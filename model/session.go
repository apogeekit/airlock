package model

import (
	"crypto/ecdsa"
	"errors"
	"time"
)

// Session is an authenticated AT Protocol session. Keep it on the server.
// JSON omits the credentials and cannot be used to restore the session.
type Session struct {
	AuthorizationContext AuthorizationContext
	ClientID             string
	ClientSigningKeyID   string

	AccessToken          string    `json:"-"`
	RefreshToken         string    `json:"-"`
	AccessTokenExpiresAt time.Time // Zero if the server did not supply a lifetime.
	Scope                string    // Granted scopes, not the scopes originally requested.

	dpopKey    *ecdsa.PrivateKey
	dpopNonces *DPoPNonceStore
}

// NewSession binds a token response to the initiating account and DPoP key.
// It does not retain the transaction, its state, or its PKCE verifier.
func NewSession(transaction *AuthorizationTransaction, tokens *TokenResponse, now time.Time) (*Session, error) {
	if transaction == nil || tokens == nil {
		return nil, errors.New("session: transaction and token response are required")
	}
	if transaction.IsExpired(now) {
		return nil, ErrLoginNotFound
	}
	if transaction.ClientID == "" || transaction.dpopKey == nil || transaction.dpopNonces == nil {
		return nil, errors.New("session: incomplete authorization transaction")
	}
	if err := tokens.validate(); err != nil {
		return nil, err
	}
	if err := tokens.ValidateSubject(transaction.AuthorizationContext.Identity.DID); err != nil {
		return nil, err
	}

	var expiresAt time.Time
	if tokens.ExpiresIn != nil {
		expiresAt = now.Add(time.Duration(*tokens.ExpiresIn) * time.Second)
	}
	return &Session{
		AuthorizationContext: transaction.AuthorizationContext,
		ClientID:             transaction.ClientID,
		ClientSigningKeyID:   transaction.ClientSigningKeyID,
		AccessToken:          tokens.AccessToken,
		RefreshToken:         tokens.RefreshToken,
		AccessTokenExpiresAt: expiresAt,
		Scope:                tokens.Scope,
		dpopKey:              transaction.dpopKey,
		dpopNonces:           transaction.dpopNonces,
	}, nil
}

// DPoPKey returns the private key to which the tokens are bound.
func (s *Session) DPoPKey() *ecdsa.PrivateKey { return s.dpopKey }

// DPoPNonces returns the session's per-origin nonces, including the token response nonce.
func (s *Session) DPoPNonces() *DPoPNonceStore { return s.dpopNonces }

// Clone returns an independent snapshot of an authenticated session. It rejects
// incomplete sessions, including those decoded from ordinary JSON. Nonce updates
// can run concurrently with Clone.
func (s *Session) Clone() (*Session, error) {
	if s == nil || s.ClientID == "" || s.AuthorizationContext.Identity.DID == "" ||
		s.AccessToken == "" || s.Scope == "" || s.dpopNonces == nil {
		return nil, errors.New("session: incomplete session")
	}
	key, err := cloneES256Key(s.dpopKey)
	if err != nil {
		return nil, err
	}
	clone := *s
	clone.AuthorizationContext.AuthorizationServer = s.AuthorizationContext.AuthorizationServer.clone()
	clone.dpopKey = key
	clone.dpopNonces = s.dpopNonces.clone()
	return &clone, nil
}

// Redact both ordinary formatting and Go-syntax dumps of session values and pointers.
func (Session) String() string     { return "Session{redacted}" }
func (s Session) GoString() string { return s.String() }
