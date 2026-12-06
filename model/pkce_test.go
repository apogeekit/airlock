package model

import (
	"encoding/base64"
	"testing"
)

func TestGenerateCodeVerifier(t *testing.T) {
	verifier, err := generateCodeVerifier()
	if err != nil {
		t.Fatalf("generateCodeVerifier: %v", err)
	}
	assertRandomOAuthValue(t, verifier)
}

func TestGenerateCodeChallengeRFC7636(t *testing.T) {
	// RFC 7636 Appendix B.
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const want = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := generateCodeChallenge(verifier); got != want {
		t.Errorf("generateCodeChallenge = %q, want %q", got, want)
	}
}

func TestGeneratePKCE(t *testing.T) {
	var previous PKCE
	for range 2 {
		pkce, err := GeneratePKCE()
		if err != nil {
			t.Fatalf("GeneratePKCE: %v", err)
		}
		assertRandomOAuthValue(t, pkce.Verifier)
		if want := generateCodeChallenge(pkce.Verifier); pkce.Challenge != want {
			t.Errorf("challenge = %q, want %q", pkce.Challenge, want)
		}
		if pkce.Verifier == previous.Verifier || pkce.Challenge == previous.Challenge {
			t.Fatal("GeneratePKCE reused a verifier or challenge")
		}
		previous = pkce
	}
}

func TestGenerateState(t *testing.T) {
	verifier, err := generateCodeVerifier()
	if err != nil {
		t.Fatalf("generateCodeVerifier: %v", err)
	}

	var previous string
	for range 2 {
		state, err := GenerateState()
		if err != nil {
			t.Fatalf("GenerateState: %v", err)
		}
		assertRandomOAuthValue(t, state)
		if state == verifier {
			t.Fatal("GenerateState reused a code verifier")
		}
		if state == previous {
			t.Fatal("GenerateState reused a prior state")
		}
		previous = state
	}
}

func assertRandomOAuthValue(t *testing.T, value string) {
	t.Helper()
	if len(value) != 43 {
		t.Fatalf("value length = %d, want 43", len(value))
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil {
		t.Fatalf("value is not unpadded Base64URL: %v", err)
	}
	if len(decoded) != 32 {
		t.Errorf("decoded value length = %d, want 32", len(decoded))
	}
}
