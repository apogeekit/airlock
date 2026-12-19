package model

import (
	"crypto/ecdsa"
	"encoding/base64"
	"reflect"
	"testing"
	"time"
)

func TestBuildDPoPTargetURI(t *testing.T) {
	for _, tt := range []struct {
		url  string
		want string
	}{
		{"https://pds.example", "https://pds.example"},
		{"https://pds.example/?#", "https://pds.example/"},
		{"https://auth.example:443/token?realm=atproto", "https://auth.example:443/token"},
		{"https://[2001:db8::1]:65535/par#section", "https://[2001:db8::1]:65535/par"},
		{"https://pds.example:8443/a%2fb//%3F%23/%7E/?q=1#frag", "https://pds.example:8443/a%2fb//%3F%23/%7E/"},
	} {
		if got, err := BuildDPoPTargetURI(tt.url); err != nil || got != tt.want {
			t.Errorf("BuildDPoPTargetURI(%q) = (%q, %v), want (%q, nil)", tt.url, got, err, tt.want)
		}
	}
}

func TestBuildDPoPTargetURIInvalidInput(t *testing.T) {
	for _, raw := range []string{
		"", "/token", "//auth.example/token", "http://auth.example/token",
		"https:token", "https:///token", "https://:443/token",
		"https://user:password@auth.example/token", "https://@auth.example/token",
		"https://auth.example:/token", "https://auth.example:0/token",
		"https://auth.example:65536/token", "https://auth.example:bad/token",
		"https://auth.example/bad path", "https://auth.example/%zz",
		"https://auth.example/token?q=%zz", "https://auth.example/token#%zz",
		"https://auth.example/token#bad\nfragment", "https://auth.example/token#\x7f",
		`https://auth.example/bad\path`,
	} {
		if got, err := BuildDPoPTargetURI(raw); err == nil || got != "" {
			t.Errorf("BuildDPoPTargetURI(%q) = (%q, %v), want empty URI and an error", raw, got, err)
		}
	}
}

func TestSignDPoPProofWireFormat(t *testing.T) {
	key, err := GenerateDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	wantHeader := map[string]any{
		"typ": "dpop+jwt",
		"alg": "ES256",
		"jwk": map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(publicKey[1:33]),
			"y":   base64.RawURLEncoding.EncodeToString(publicKey[33:65]),
		},
	}
	const targetURL = "https://pds.example:8443/xrpc/a%2Fb?cursor=123#section"
	now := time.Unix(1_730_000_000, 900_000_000)
	for _, tt := range []struct {
		name        string
		method      string
		nonce       string
		accessToken string
	}{
		{"no optional claims", "POST", "", ""},
		{"nonce only", "POST", "server-nonce", ""},
		{"token only", "GET", "", "access-token"},
		{"both claims", "GET", "server-nonce", "access-token"},
		{"case-sensitive method", "X-Sync", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wantClaims := map[string]any{
				"htm": tt.method,
				"htu": "https://pds.example:8443/xrpc/a%2Fb",
				"iat": float64(1_730_000_000),
			}
			if tt.nonce != "" {
				wantClaims["nonce"] = tt.nonce
			}
			if tt.accessToken != "" {
				// Unpadded base64url of SHA-256("access-token").
				wantClaims["ath"] = "Pxa-1wifRlPl7yG_0oJNfzqq7MelmOfonFgOFgapzFI"
			}

			var previousID string
			for range 2 {
				proof, err := SignDPoPProof(key, tt.method, targetURL, tt.nonce, tt.accessToken, now)
				if err != nil {
					t.Fatal(err)
				}
				header, claims := verifyES256JWT(t, proof, &key.PublicKey)
				if !reflect.DeepEqual(header, wantHeader) {
					t.Errorf("header = %v, want %v", header, wantHeader)
				}
				id, ok := claims["jti"].(string)
				if !ok || id == previousID {
					t.Fatal("expected a fresh JWT ID on each call")
				}
				assertRandomOAuthValue(t, id)
				previousID = id
				delete(claims, "jti")
				if !reflect.DeepEqual(claims, wantClaims) {
					t.Errorf("claims = %v, want %v", claims, wantClaims)
				}
			}
		})
	}
}

func TestSignDPoPProofInvalidInput(t *testing.T) {
	key, err := GenerateDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	const target = "https://auth.example/token"
	if proof, err := SignDPoPProof(key, "GET", target, "", "invalid=token", time.Now()); err == nil || proof != "" {
		t.Error("signed a proof for an invalid DPoP access token")
	}
	for _, tt := range []struct {
		name   string
		key    *ecdsa.PrivateKey
		method string
		url    string
	}{
		{"nil key", nil, "POST", target},
		{"missing coordinates", &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: key.Curve}, D: key.D}, "POST", target},
		{"missing scalar", &ecdsa.PrivateKey{PublicKey: key.PublicKey}, "POST", target},
		{"empty method", key, "", target},
		{"space in method", key, "GET ", target},
		{"separator in method", key, "GET/", target},
		{"non-ASCII method", key, "GÉT", target},
		{"insecure URL", key, "POST", "http://auth.example/token"},
		{"credentials", key, "POST", "https://user@auth.example/token"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			proof, err := SignDPoPProof(tt.key, tt.method, tt.url, "", "", time.Unix(1_730_000_000, 0))
			if err == nil || proof != "" {
				t.Fatalf("got proof of length %d and error %v, want empty proof and an error", len(proof), err)
			}
		})
	}
}
