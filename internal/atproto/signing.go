package atproto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

const kty = "EC"
const crv = "P-256"

func (j JWK) KeyID() string {
	canonical := fmt.Sprintf(
		`{"crv":%q,"kty":%q,"x":%q,"y":%q}`,
		j.Crv, j.Kty, j.X, j.Y,
	)
	hash := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func PublicJWK(key *ecdsa.PublicKey) (*JWK, error) {
	if key == nil {
		return nil, fmt.Errorf("public JWK: key is nil")
	}
	if key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("public JWK: key must use P-256")
	}

	if key.X == nil || key.Y == nil {
		return nil, fmt.Errorf("public JWK: key coordinates must not be nil")
	}

	keyBytes, err := key.Bytes()
	if err != nil {
		return nil, fmt.Errorf("public JWK: encode public key: %w", err)
	}

	x := base64.RawURLEncoding.EncodeToString(keyBytes[1:33])
	y := base64.RawURLEncoding.EncodeToString(keyBytes[33:65])

	jwk := &JWK{
		Kty: kty,
		Crv: crv,
		X:   x,
		Y:   y,
	}
	jwk.Kid = jwk.KeyID()
	return jwk, nil
}

func getSigningKey() (*ecdsa.PrivateKey, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	return privateKey, nil
}
