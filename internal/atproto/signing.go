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

// PublicJWK constructs a P-256 JWK from an uncompressed SEC 1 public key.
func PublicJWK(publicKeySEC1 []byte) (*JWK, error) {
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), publicKeySEC1)
	if err != nil {
		return nil, fmt.Errorf("public JWK: parse P-256 public key: %w", err)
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
