package atproto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
)

func getSigningKey() (*ecdsa.PrivateKey, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	return privateKey, nil
}

type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func PublicJWK(key *ecdsa.PublicKey, kid string) (*JWK, error) {
	const kty = "EC"
	const crv = "P-256"

	keyBytes, err := key.Bytes()
	if err != nil {
		return nil ,err
	}

	x := base64.RawURLEncoding.EncodeToString(keyBytes[1:33])
	y := base64.RawURLEncoding.EncodeToString(keyBytes[33:65])

	return &JWK{
		kty,
		crv,
		kid,
		x,
		y,
	}, nil
}
