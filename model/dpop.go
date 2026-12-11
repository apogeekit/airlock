package model

import "crypto/ecdsa"

// GenerateDPoPKey generates a fresh ECDSA P-256 private key for one OAuth session.
func GenerateDPoPKey() (*ecdsa.PrivateKey, error) {
	return getSigningKey()
}
