package model

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/apogeekit/airlock/internal/commons"
)

// DPoPHeader identifies the proof type, signing algorithm and session public key.
type DPoPHeader struct {
	Typ string  `json:"typ"`
	Alg string  `json:"alg"`
	JWK DPoPJWK `json:"jwk"`
}

// DPoPJWK is the public P-256 key embedded in a proof, without a key ID.
type DPoPJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// DPoPClaims binds a proof to one HTTP request (RFC 9449 §4.2).
type DPoPClaims struct {
	JWTID           string `json:"jti"`
	HTTPMethod      string `json:"htm"`
	TargetURI       string `json:"htu"`
	IssuedAt        int64  `json:"iat"`
	Nonce           string `json:"nonce,omitempty"`
	AccessTokenHash string `json:"ath,omitempty"`
}

// GenerateDPoPKey generates a fresh ECDSA P-256 private key for one OAuth session.
func GenerateDPoPKey() (*ecdsa.PrivateKey, error) {
	return getSigningKey()
}

// BuildDPoPTargetURI returns the HTTPS request URI without its query or fragment.
func BuildDPoPTargetURI(rawURL string) (string, error) {
	u, err := parseHTTPSURL(rawURL)
	if err != nil {
		return "", fmt.Errorf("DPoP target URI: %w", err)
	}
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String(), nil
}

// SignDPoPProof signs a fresh proof with the session key. Empty nonce and
// accessToken values omit the nonce and ath claims, respectively.
func SignDPoPProof(
	key *ecdsa.PrivateKey,
	method string,
	targetURL string,
	nonce string,
	accessToken string,
	now time.Time,
) (string, error) {
	// HTTP methods are case-sensitive tokens (RFC 9110 §§5.6.2, 9.1).
	if method == "" || strings.ContainsFunc(method, func(r rune) bool {
		return !isVisibleASCII(r) || strings.ContainsRune(`"(),/:;<=>?@[\]{}`, r)
	}) {
		return "", errors.New("DPoP proof: invalid HTTP method")
	}
	if accessToken != "" && !ValidDPoPAccessToken(accessToken) {
		return "", errors.New("DPoP proof: invalid access token")
	}
	targetURI, err := BuildDPoPTargetURI(targetURL)
	if err != nil {
		return "", err
	}
	jwk, err := signingKeyJWK(key)
	if err != nil {
		return "", fmt.Errorf("DPoP proof: %w", err)
	}
	jti, err := randomOAuthValue()
	if err != nil {
		return "", fmt.Errorf("DPoP proof: generate JWT ID: %w", err)
	}

	header := DPoPHeader{
		Typ: "dpop+jwt",
		Alg: commons.OAuthSigningAlgorithm,
		JWK: DPoPJWK{Kty: jwk.Kty, Crv: jwk.Crv, X: jwk.X, Y: jwk.Y},
	}
	claims := DPoPClaims{
		JWTID:      jti,
		HTTPMethod: method,
		TargetURI:  targetURI,
		IssuedAt:   now.Unix(),
		Nonce:      nonce,
	}
	if accessToken != "" {
		digest := sha256.Sum256([]byte(accessToken))
		claims.AccessTokenHash = base64.RawURLEncoding.EncodeToString(digest[:])
	}

	proof, err := SignJWT(key, header, claims)
	if err != nil {
		return "", fmt.Errorf("DPoP proof: %w", err)
	}
	return proof, nil
}
