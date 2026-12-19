package model

import (
	"crypto/ecdsa"
	"errors"
	"time"
)

const DefaultRefreshBuffer = 30 * time.Second

// Session is a server-side AT Protocol session. JSON omits credentials.
type Session struct {
	AuthorizationContext AuthorizationContext
	ClientID             string
	ClientSigningKeyID   string

	AccessToken          string        `json:"-"`
	RefreshToken         string        `json:"-"`
	AccessTokenExpiresAt time.Time     // Zero if unknown.
	AccessTokenLifetime  time.Duration // Original expires_in, or zero.
	Scope                string        // Granted scopes.

	dpopKey    *ecdsa.PrivateKey
	dpopNonces *DPoPNonceStore
}

// NewSession binds a token response to the initiating account and DPoP key.
func NewSession(transaction *AuthorizationTransaction, tokens *TokenResponse, now time.Time) (*Session, error) {
	if transaction == nil || tokens == nil {
		return nil, errors.New("session: transaction and token response are required")
	}
	if transaction.IsExpired(now) {
		return nil, ErrLoginNotFound
	}
	session := Session{
		AuthorizationContext: transaction.AuthorizationContext,
		ClientID:             transaction.ClientID,
		ClientSigningKeyID:   transaction.ClientSigningKeyID,
		dpopKey:              transaction.dpopKey,
		dpopNonces:           transaction.dpopNonces,
	}
	return session.WithTokens(tokens, now)
}

// WithTokens returns an updated session sharing the original DPoP key and nonces.
func (s Session) WithTokens(tokens *TokenResponse, now time.Time) (*Session, error) {
	if tokens == nil || s.ClientID == "" || s.dpopKey == nil || s.dpopNonces == nil {
		return nil, errors.New("session: incomplete session or missing token response")
	}
	if err := tokens.validate(); err != nil {
		return nil, err
	}
	if err := tokens.ValidateSubject(s.AuthorizationContext.Identity.DID); err != nil {
		return nil, err
	}

	s.AccessToken = tokens.AccessToken
	s.Scope = tokens.Scope
	if tokens.RefreshToken != "" { // Rotation is optional (RFC 6749 §6).
		s.RefreshToken = tokens.RefreshToken
	}
	s.AccessTokenLifetime = 0
	s.AccessTokenExpiresAt = time.Time{}
	if tokens.ExpiresIn != nil {
		s.AccessTokenLifetime = time.Duration(*tokens.ExpiresIn) * time.Second
		s.AccessTokenExpiresAt = now.Add(s.AccessTokenLifetime)
	}
	return &s, nil
}

// IsAccessTokenExpired returns true at or after a known deadline.
func (s *Session) IsAccessTokenExpired(now time.Time) bool {
	return !s.AccessTokenExpiresAt.IsZero() && !now.Before(s.AccessTokenExpiresAt)
}

func (s *Session) CanRefresh() bool {
	return s.RefreshToken != ""
}

// NeedsRefresh applies the buffer only to refreshable tokens, capped at
// half the original lifetime when known.
func (s *Session) NeedsRefresh(now time.Time, buffer time.Duration) bool {
	if buffer <= 0 || !s.CanRefresh() {
		return s.IsAccessTokenExpired(now)
	}
	if s.AccessTokenLifetime > 0 {
		buffer = min(buffer, s.AccessTokenLifetime/2)
	}
	return s.IsAccessTokenExpired(now.Add(buffer))
}

// DPoPKey returns the private key to which the tokens are bound.
func (s *Session) DPoPKey() *ecdsa.PrivateKey { return s.dpopKey }

// DPoPNonces returns the session's per-origin nonces.
func (s *Session) DPoPNonces() *DPoPNonceStore { return s.dpopNonces }

// SameLogin compares the bindings that stay fixed across token rotations.
func (s *Session) SameLogin(other *Session) bool {
	return s != nil && other != nil && s.ClientID == other.ClientID &&
		s.ClientSigningKeyID == other.ClientSigningKeyID &&
		s.AuthorizationContext.Identity.DID == other.AuthorizationContext.Identity.DID &&
		s.AuthorizationContext.AuthorizationServer.Issuer == other.AuthorizationContext.AuthorizationServer.Issuer &&
		s.dpopKey != nil && other.dpopKey != nil && s.dpopKey.Equal(other.dpopKey)
}

// Clone snapshots a complete session, even during concurrent nonce updates.
func (s *Session) Clone() (*Session, error) {
	if s == nil || s.ClientID == "" || s.AuthorizationContext.Identity.DID == "" ||
		!ValidDPoPAccessToken(s.AccessToken) || s.Scope == "" || s.dpopNonces == nil {
		return nil, errors.New("session: incomplete session")
	}
	key, err := CloneSigningKey(s.dpopKey)
	if err != nil {
		return nil, err
	}
	clone := *s
	clone.AuthorizationContext.AuthorizationServer = s.AuthorizationContext.AuthorizationServer.clone()
	clone.dpopKey = key
	clone.dpopNonces = s.dpopNonces.clone()
	return &clone, nil
}

func (Session) String() string     { return "Session{redacted}" }
func (s Session) GoString() string { return s.String() }
