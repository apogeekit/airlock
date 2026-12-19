package model

import (
	"crypto/ecdsa"
	"fmt"
	"time"

	"github.com/apogeekit/airlock/internal/commons"
)

const clientAssertionLifetime = 60 * time.Second

// ClientAssertionHeader identifies the algorithm and signing key in the client's JWKS.
type ClientAssertionHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

// ClientAssertionClaims holds the claims for AT Protocol OAuth client authentication.
type ClientAssertionClaims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	Audience  string `json:"aud"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
	JWTID     string `json:"jti"`
}

// SignClientAssertion signs a private_key_jwt with the authorization server's origin as its audience.
func SignClientAssertion(key *ecdsa.PrivateKey, clientID, issuer string, now time.Time) (string, error) {
	assertion, _, err := signClientAssertion(key, clientID, issuer, "", now)
	return assertion, err
}

// SignClientAssertion records the client key ID used for PAR, rejecting a
// different key if the transaction is already bound to one.
func (t *AuthorizationTransaction) SignClientAssertion(key *ecdsa.PrivateKey, now time.Time) (string, error) {
	issuer := t.AuthorizationContext.AuthorizationServer.Issuer
	assertion, kid, err := signClientAssertion(key, t.ClientID, issuer, t.ClientSigningKeyID, now)
	if err == nil && t.ClientSigningKeyID == "" {
		t.ClientSigningKeyID = kid
	}
	return assertion, err
}

// SignClientAssertion requires the client key bound at login.
func (s *Session) SignClientAssertion(key *ecdsa.PrivateKey, now time.Time) (string, error) {
	if key == nil || s.ClientSigningKeyID == "" {
		return "", ErrSigningKeyUnavailable
	}
	issuer := s.AuthorizationContext.AuthorizationServer.Issuer
	assertion, _, err := signClientAssertion(key, s.ClientID, issuer, s.ClientSigningKeyID, now)
	return assertion, err
}

// ClientSigningKeyID returns the kid used in client assertions.
func ClientSigningKeyID(key *ecdsa.PrivateKey) (string, error) {
	jwk, err := signingKeyJWK(key)
	if err != nil {
		return "", err
	}
	return jwk.Kid, nil
}

func signClientAssertion(key *ecdsa.PrivateKey, clientID, issuer, expectedKeyID string, now time.Time) (assertion, kid string, err error) {
	if err := ValidateConfidentialClientID(clientID); err != nil {
		return "", "", fmt.Errorf("client assertion: invalid client ID: %w", err)
	}
	if err := ValidateAuthorizationServerOrigin(issuer); err != nil {
		return "", "", fmt.Errorf("client assertion: invalid issuer: %w", err)
	}
	kid, err = ClientSigningKeyID(key)
	if err != nil {
		return "", "", fmt.Errorf("client assertion: %w", err)
	}
	if expectedKeyID != "" && kid != expectedKeyID {
		return "", "", ErrSigningKeyUnavailable
	}
	jti, err := randomOAuthValue()
	if err != nil {
		return "", "", fmt.Errorf("client assertion: generate JWT ID: %w", err)
	}

	header := ClientAssertionHeader{Alg: commons.OAuthSigningAlgorithm, Kid: kid}
	claims := ClientAssertionClaims{
		Issuer:    clientID,
		Subject:   clientID,
		Audience:  issuer,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(clientAssertionLifetime).Unix(),
		JWTID:     jti,
	}
	assertion, err = SignJWT(key, header, claims)
	if err != nil {
		return "", "", fmt.Errorf("client assertion: %w", err)
	}
	return assertion, header.Kid, nil
}
