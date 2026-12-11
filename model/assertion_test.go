package model

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestGenerateClientAssertionWireFormat(t *testing.T) {
	key, err := getSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := NewClientMetadata(publicKey, ClientConfig{
		BaseURL: "https://client.example",
		Scope:   "atproto",
	})
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://auth.example:8443"
	now := time.Unix(1_730_000_000, 900_000_000)
	wantHeader := map[string]any{"alg": "ES256", "kid": metadata.JWKS.Keys[0].Kid}
	wantClaims := map[string]any{
		"iss": metadata.ClientID,
		"sub": metadata.ClientID,
		"aud": issuer,
		"iat": float64(1_730_000_000),
		"exp": float64(1_730_000_060),
	}

	var previousID string
	for range 2 {
		token, err := GenerateClientAssertion(key, metadata.ClientID, issuer, now)
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(token, ".")
		if len(parts) != 3 {
			t.Fatalf("JWT has %d components, want 3", len(parts))
		}
		header := decodeClientAssertionObject(t, parts[0])
		if !maps.Equal(header, wantHeader) {
			t.Errorf("header = %v, want %v", header, wantHeader)
		}
		claims := decodeClientAssertionObject(t, parts[1])
		id, ok := claims["jti"].(string)
		if !ok || id == "" || id == previousID {
			t.Error("expected a fresh non-empty JWT ID on each call")
		}
		previousID = id
		delete(claims, "jti")
		if !maps.Equal(claims, wantClaims) {
			t.Errorf("claims = %v, want %v", claims, wantClaims)
		}

		signature, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || len(signature) != 64 {
			t.Fatalf("expected a 64-byte ES256 signature, got length %d and error %v", len(signature), err)
		}
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
		if !ecdsa.Verify(&key.PublicKey, digest[:], r, s) {
			t.Error("client assertion signature does not verify")
		}
	}
}

func TestGenerateClientAssertionInvalidInput(t *testing.T) {
	key, err := getSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	const clientID = "https://client.example/metadata.json"
	const issuer = "https://auth.example"
	now := time.Unix(1_730_000_000, 0)

	for _, invalid := range []string{
		"", "client", "http://localhost", "https:///metadata.json",
		"https://[client.example]/metadata.json",
		"https://client.example/metadata-\xff.json",
		"https://user@client.example/metadata.json",
		"https://client.example/metadata.json#",
		"https://client.example:8443/metadata.json",
		"https://client.example", "https://client.example/",
		"https://client.example/dir/%2e%2e/metadata.json",
	} {
		t.Run("client ID "+invalid, func(t *testing.T) {
			if token, err := GenerateClientAssertion(key, invalid, issuer, now); token != "" || err == nil || !strings.Contains(err.Error(), "client ID") {
				t.Fatalf("got token of length %d and error %v, want empty token and client ID error", len(token), err)
			}
		})
	}

	for _, invalid := range []string{
		"", "auth.example", "http://auth.example",
		"https://[auth.example]", "https://2001:db8::1234",
		issuer + "/", issuer + "/token", issuer + "?", issuer + ":443",
	} {
		t.Run("issuer "+invalid, func(t *testing.T) {
			if token, err := GenerateClientAssertion(key, clientID, invalid, now); token != "" || err == nil || !strings.Contains(err.Error(), "issuer") {
				t.Fatalf("got token of length %d and error %v, want empty token and issuer error", len(token), err)
			}
		})
	}

	otherCurve, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		key  *ecdsa.PrivateKey
	}{
		{"nil key", nil},
		{"missing coordinates", &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()}, D: key.D}},
		{"missing scalar", &ecdsa.PrivateKey{PublicKey: key.PublicKey}},
		{"wrong curve", otherCurve},
		{"off curve", &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}, D: key.D}},
		{"mismatched public key", &ecdsa.PrivateKey{PublicKey: key.PublicKey, D: new(big.Int).Sub(elliptic.P256().Params().N, key.D)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if token, err := GenerateClientAssertion(tt.key, clientID, issuer, now); token != "" || err == nil {
				t.Fatalf("got token of length %d and error %v, want empty token and key error", len(token), err)
			}
		})
	}
}

func decodeClientAssertionObject(t *testing.T, encoded string) map[string]any {
	t.Helper()
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	return object
}
