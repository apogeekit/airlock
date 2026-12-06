package client

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"

	"github.com/apogeekit/airlock/model"
)

// GeneratePKCE creates a fresh code verifier and its RFC 7636 S256 challenge.
func GeneratePKCE() (model.PKCE, error) {
	verifier, err := randomOAuthValue()
	if err != nil {
		return model.PKCE{}, fmt.Errorf("generate PKCE verifier: %w", err)
	}

	digest := sha256.Sum256([]byte(verifier))
	return model.PKCE{
		Verifier:  verifier,
		Challenge: base64.RawURLEncoding.EncodeToString(digest[:]),
	}, nil
}

// GenerateState creates a fresh URL-safe state value for an OAuth request.
func GenerateState() (string, error) {
	state, err := randomOAuthValue()
	if err != nil {
		return "", fmt.Errorf("generate OAuth state: %w", err)
	}
	return state, nil
}

func randomOAuthValue() (string, error) {
	var entropy [32]byte
	if _, err := io.ReadFull(rand.Reader, entropy[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(entropy[:]), nil
}
