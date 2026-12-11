package model

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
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

// SignJWT signs a compact JWT with a P-256 private key. The header must
// marshal to a JSON object with an "alg" value of "ES256".
func SignJWT(key *ecdsa.PrivateKey, header, payload any) (string, error) {
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("sign JWT: marshal header: %w", err)
	}
	if err := validateES256Header(headerJSON); err != nil {
		return "", fmt.Errorf("sign JWT: %w", err)
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("sign JWT: marshal payload: %w", err)
	}
	if err := validateES256Key(key); err != nil {
		return "", fmt.Errorf("sign JWT: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign JWT: ECDSA: %w", err)
	}
	return signingInput + "." + encodeES256Signature(r, s), nil
}

func validateES256Header(headerJSON []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(headerJSON))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return errors.New("header must be a JSON object")
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		name := token.(string)
		if _, exists := fields[name]; exists {
			return fmt.Errorf("duplicate header parameter %q", name)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		fields[name] = value
	}

	var alg string
	if err := json.Unmarshal(fields["alg"], &alg); err != nil || alg != "ES256" {
		return errors.New(`header must declare "alg": "ES256"`)
	}
	return nil
}

func validateES256Key(key *ecdsa.PrivateKey) error {
	switch {
	case key == nil:
		return errors.New("private key is required")
	case key.Curve != elliptic.P256():
		return errors.New("ES256 requires a P-256 private key")
	case key.D == nil || key.X == nil || key.Y == nil:
		return errors.New("incomplete P-256 private key")
	}

	scalar, err := key.Bytes()
	if err != nil {
		return fmt.Errorf("invalid P-256 private key: %w", err)
	}
	// Bytes validates the scalar and public point separately, not as a pair.
	derived, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		return fmt.Errorf("invalid P-256 private key: %w", err)
	}
	if !key.PublicKey.Equal(&derived.PublicKey) {
		return errors.New("P-256 public key does not match the private scalar")
	}
	return nil
}

func encodeES256Signature(r, s *big.Int) string {
	// RFC 7518 §3.4 requires two 32-byte big-endian integers, not DER.
	const scalarSize = 32
	var signature [2 * scalarSize]byte
	r.FillBytes(signature[:scalarSize])
	s.FillBytes(signature[scalarSize:])
	return base64.RawURLEncoding.EncodeToString(signature[:])
}

func getSigningKey() (*ecdsa.PrivateKey, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	return privateKey, nil
}
