package model

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
)

// PKCE holds a code verifier and its S256 challenge for one authorization request.
type PKCE struct {
	Verifier  string
	Challenge string
}

// GeneratePKCE creates a fresh verifier and its matching challenge.
func GeneratePKCE() (PKCE, error) {
	verifier, err := generateCodeVerifier()
	if err != nil {
		return PKCE{}, err
	}
	return PKCE{Verifier: verifier, Challenge: generateCodeChallenge(verifier)}, nil
}

// GenerateState returns a fresh random OAuth state value for an authorization request.
func GenerateState() (string, error) {
	return randomOAuthValue()
}

// generateCodeVerifier returns a fresh 43-character RFC 7636 code verifier.
func generateCodeVerifier() (string, error) {
	return randomOAuthValue()
}

// generateCodeChallenge returns the RFC 7636 S256 challenge for verifier.
func generateCodeChallenge(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func randomOAuthValue() (string, error) {
	var entropy [32]byte
	if _, err := io.ReadFull(rand.Reader, entropy[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(entropy[:]), nil
}
