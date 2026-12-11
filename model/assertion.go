package model

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net/url"
	"strings"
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

// GenerateClientAssertion signs a private_key_jwt with the authorization server's origin as its audience.
func GenerateClientAssertion(key *ecdsa.PrivateKey, clientID, issuer string, now time.Time) (string, error) {
	if err := validateConfidentialClientID(clientID); err != nil {
		return "", fmt.Errorf("client assertion: invalid client ID: %w", err)
	}
	if err := ValidateAuthorizationServerOrigin(issuer); err != nil {
		return "", fmt.Errorf("client assertion: invalid issuer: %w", err)
	}
	// PublicKey.Bytes requires non-nil coordinates. SignJWT validates the private key.
	if key == nil || key.X == nil || key.Y == nil {
		return "", errors.New("client assertion: signing key with a public point is required")
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		return "", fmt.Errorf("client assertion: encode signing public key: %w", err)
	}
	jwk, err := PublicJWK(publicKey)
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

func validateConfidentialClientID(raw string) error {
	u, err := parseOAuthHTTPSURL(raw)
	if err != nil {
		return err
	}
	if u.Port() != "" {
		return errors.New("must not include a port")
	}
	path := u.EscapedPath()
	if path == "" || path == "/" {
		return errors.New("must have a non-root metadata document path")
	}
	for segment := range strings.SplitSeq(path, "/") {
		decoded, _ := url.PathUnescape(segment) // EscapedPath returns valid escapes.
		if decoded == "." || decoded == ".." {
			return errors.New("must not contain dot path segments")
		}
	}
	return nil
}
