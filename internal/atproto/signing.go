package atproto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

const kty = "EC"
const crv = "P-256"

func PublicJWK(key *ecdsa.PublicKey, kid string) (*JWK, error) {
	if key == nil {
		return nil, fmt.Errorf("public JWK: key is nil")
	}
	if key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("public JWK: key must use P-256")
	}

	keyBytes, err := key.Bytes()
	if err != nil {
		return nil, fmt.Errorf("public JWK: encode public key: %w", err)
	}

	x := base64.RawURLEncoding.EncodeToString(keyBytes[1:33])
	y := base64.RawURLEncoding.EncodeToString(keyBytes[33:65])

	return &JWK{
		Kty: kty,
		Crv: crv,
		Kid: kid,
		X:   x,
		Y:   y,
	}, nil
}

func getSigningKey() (*ecdsa.PrivateKey, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	return privateKey, nil
}
