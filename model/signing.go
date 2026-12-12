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

	"github.com/apogeekit/airlock/commons"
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

func signingKeyJWK(key *ecdsa.PrivateKey) (*JWK, error) {
	// PublicKey.Bytes requires non-nil coordinates. SignJWT validates the private key.
	if key == nil || key.X == nil || key.Y == nil {
		return nil, errors.New("signing key with a public point is required")
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("encode signing public key: %w", err)
	}
	return PublicJWK(publicKey)
}

// SignJWT signs a compact JWT with a P-256 private key.
func SignJWT(key *ecdsa.PrivateKey, header, payload any) (string, error) {
	headerJSON, headerFields, err := marshalJWTObject(header)
	if err != nil {
		return "", fmt.Errorf("sign JWT: header: %w", err)
	}
	if err := validateES256Header(headerFields); err != nil {
		return "", fmt.Errorf("sign JWT: header: %w", err)
	}
	payloadJSON, _, err := marshalJWTObject(payload)
	if err != nil {
		return "", fmt.Errorf("sign JWT: payload: %w", err)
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

func marshalJWTObject(value any) ([]byte, map[string]json.RawMessage, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, nil, errors.New("must be a JSON object")
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, nil, err
		}
		name := token.(string)
		if _, exists := fields[name]; exists {
			return nil, nil, fmt.Errorf("duplicate JSON member %q", name)
		}
		var field json.RawMessage
		if err := decoder.Decode(&field); err != nil {
			return nil, nil, err
		}
		fields[name] = field
	}
	return data, fields, nil
}

func validateES256Header(fields map[string]json.RawMessage) error {
	var alg string
	if err := json.Unmarshal(fields["alg"], &alg); err != nil || alg != commons.OAuthSigningAlgorithm {
		return fmt.Errorf(`must declare "alg": %q`, commons.OAuthSigningAlgorithm)
	}
	for _, name := range []string{"b64", "crit"} {
		if _, present := fields[name]; present {
			return fmt.Errorf("unsupported parameter %q", name)
		}
	}
	return nil
}

func validateES256Key(key *ecdsa.PrivateKey) error {
	switch {
	case key == nil:
		return errors.New("private key is required")
	case key.Curve != elliptic.P256():
		return errors.New(commons.OAuthSigningAlgorithm + " requires a P-256 private key")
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
