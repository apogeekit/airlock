package model

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"maps"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestSignClientAssertionWireFormat(t *testing.T) {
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
		token, err := SignClientAssertion(key, metadata.ClientID, issuer, now)
		if err != nil {
			t.Fatal(err)
		}
		header, claims := verifyES256JWT(t, token, &key.PublicKey)
		if !maps.Equal(header, wantHeader) {
			t.Errorf("header = %v, want %v", header, wantHeader)
		}
		id, ok := claims["jti"].(string)
		if !ok || id == "" || id == previousID {
			t.Error("expected a fresh non-empty JWT ID on each call")
		}
		previousID = id
		delete(claims, "jti")
		if !maps.Equal(claims, wantClaims) {
			t.Errorf("claims = %v, want %v", claims, wantClaims)
		}
	}
}

func TestSessionSignClientAssertion(t *testing.T) {
	key, err := getSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	tx, tokens := sessionInputs(t)
	tx.ClientSigningKeyID = ""
	now := time.Now()
	if _, err := tx.SignClientAssertion(key, now); err != nil {
		t.Fatal(err)
	}
	session, err := NewSession(tx, tokens, now)
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := session.SignClientAssertion(key, now)
	if err != nil {
		t.Fatal(err)
	}
	header, _ := verifyES256JWT(t, assertion, &key.PublicKey)
	if tx.ClientSigningKeyID == "" || header["kid"] != tx.ClientSigningKeyID {
		t.Error("session assertion did not use the original client key ID")
	}
}

func TestSignClientAssertionInvalidInput(t *testing.T) {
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
			if token, err := SignClientAssertion(key, invalid, issuer, now); token != "" || err == nil || !strings.Contains(err.Error(), "client ID") {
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
			if token, err := SignClientAssertion(key, clientID, invalid, now); token != "" || err == nil || !strings.Contains(err.Error(), "issuer") {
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
			if token, err := SignClientAssertion(tt.key, clientID, issuer, now); token != "" || err == nil {
				t.Fatalf("got token of length %d and error %v, want empty token and key error", len(token), err)
			}
		})
	}
}
