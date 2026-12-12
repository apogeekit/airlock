package model

import (
	"crypto/ecdsa"
	"fmt"
	"time"

	"github.com/apogeekit/airlock/commons"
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
	if err := validateConfidentialClientID(clientID); err != nil {
		return "", fmt.Errorf("client assertion: invalid client ID: %w", err)
	}
	if err := ValidateAuthorizationServerOrigin(issuer); err != nil {
		return "", fmt.Errorf("client assertion: invalid issuer: %w", err)
	}
	jwk, err := signingKeyJWK(key)
	if err != nil {
		return "", fmt.Errorf("client assertion: %w", err)
	}
	jti, err := randomOAuthValue()
	if err != nil {
		return "", fmt.Errorf("client assertion: generate JWT ID: %w", err)
	}

	header := ClientAssertionHeader{Alg: commons.OAuthSigningAlgorithm, Kid: jwk.Kid}
	claims := ClientAssertionClaims{
		Issuer:    clientID,
		Subject:   clientID,
		Audience:  issuer,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(clientAssertionLifetime).Unix(),
		JWTID:     jti,
	}
	assertion, err := SignJWT(key, header, claims)
	if err != nil {
		return "", fmt.Errorf("client assertion: %w", err)
	}
	return assertion, nil
}
