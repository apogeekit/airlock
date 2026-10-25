package atproto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestNewClientMetadata(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	metadata, err := NewClientMetadata("https://backend.example", &key.PublicKey)
	if err != nil {
		t.Fatalf("create metadata: %v", err)
	}
	data, err := json.Marshal(metadata)
	if err != nil {
		t.Fatalf("marshal metadata: %v", err)
	}

	var got struct {
		ClientID     string   `json:"client_id"`
		RedirectURIs []string `json:"redirect_uris"`
		JWKS         struct {
			Keys []map[string]json.RawMessage `json:"keys"`
		} `json:"jwks"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("decode metadata JSON: %v", err)
	}
	if got.ClientID != "https://backend.example/oauth/client-metadata.json" {
		t.Errorf("unexpected client ID: %q", got.ClientID)
	}
	if len(got.RedirectURIs) != 1 || got.RedirectURIs[0] != "https://backend.example/oauth/callback" {
		t.Errorf("unexpected redirect URIs: %v", got.RedirectURIs)
	}
	if len(got.JWKS.Keys) != 1 {
		t.Fatalf("JWKS has %d keys, want 1", len(got.JWKS.Keys))
	}
	publicKey := got.JWKS.Keys[0]
	want := map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"kid": "signing-key",
		"x":   base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32))),
		"y":   base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 32))),
	}
	if len(publicKey) != len(want) {
		t.Errorf("JWK has %d fields, want only the %d public fields", len(publicKey), len(want))
	}
	for name, expected := range want {
		var value string
		if err := json.Unmarshal(publicKey[name], &value); err != nil || value != expected {
			t.Errorf("unexpected public JWK field %q: %s", name, publicKey[name])
		}
	}
	for _, name := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "D", "PrivateKey"} {
		if bytes.Contains(data, []byte(`"`+name+`":`)) {
			t.Errorf("JSON contains private-key field %q", name)
		}
	}
	privateScalar := base64.RawURLEncoding.EncodeToString(key.D.FillBytes(make([]byte, 32)))
	if bytes.Contains(data, []byte(privateScalar)) {
		t.Error("JSON contains the private signing scalar")
	}
}
