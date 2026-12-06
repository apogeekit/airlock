package client

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

func TestGeneratePKCE(t *testing.T) {
	pkce, err := GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	checkRandomOAuthValue(t, pkce.Verifier)

	digest := sha256.Sum256([]byte(pkce.Verifier))
	want := base64.RawURLEncoding.EncodeToString(digest[:])
	if pkce.Challenge != want {
		t.Errorf("challenge = %q, want %q", pkce.Challenge, want)
	}

	next, err := GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	if next.Verifier == pkce.Verifier {
		t.Error("GeneratePKCE reused the verifier")
	}
}

func TestGenerateState(t *testing.T) {
	state, err := GenerateState()
	if err != nil {
		t.Fatal(err)
	}
	checkRandomOAuthValue(t, state)

	next, err := GenerateState()
	if err != nil {
		t.Fatal(err)
	}
	if next == state {
		t.Error("GenerateState reused the state value")
	}
}

func checkRandomOAuthValue(t *testing.T, value string) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != value {
		t.Fatalf("got %q, want 32 bytes in unpadded base64url", value)
	}
}
