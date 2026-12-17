package model

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseTokenResponse(t *testing.T) {
	const data = `{
		"access_token":"access", "token_type":"dpop",
		"scope":"transition:generic atproto", "sub":"did:web:alice.example",
		"ACCESS_TOKEN":"ignored", "extension":42
	}`
	got, err := ParseTokenResponse([]byte(data))
	want := TokenResponse{
		AccessToken: "access", TokenType: "dpop",
		Scope: "transition:generic atproto", Subject: "did:web:alice.example",
	}
	if err != nil || got == nil || *got != want {
		t.Fatalf("expected a DPoP token without optional fields, got error %v", err)
	}
}

func TestParseTokenResponseWithLifetime(t *testing.T) {
	const data = `{
		"access_token":"example-access-token", "refresh_token":"example-refresh-token",
		"token_type":"DPoP", "expires_in":%d, "scope":"atproto transition:generic",
		"sub":"did:plc:ewvi7nxzyoun6zhxrhs64oiz"
	}`
	for _, seconds := range []int64{1, 3600, 9_223_372_036} {
		got, err := ParseTokenResponse([]byte(fmt.Sprintf(data, seconds)))
		if err != nil || got == nil || got.ExpiresIn == nil || *got.ExpiresIn != seconds ||
			got.RefreshToken != "example-refresh-token" || got.Scope != "atproto transition:generic" {
			t.Errorf("expected granted scopes, refresh token and %d-second lifetime, got error %v", seconds, err)
		}
	}
}

func TestParseTokenResponseToken68(t *testing.T) {
	const data = `{"access_token":"%s","refresh_token":"opaque!#$&=token","token_type":"DPoP","scope":"atproto","sub":"did:web:alice.example"}`
	for _, token := range []string{"A", "aZ09-._~+/", "padded=", "more===", "a.b.c"} {
		got, err := ParseTokenResponse([]byte(fmt.Sprintf(data, token)))
		if err != nil || got.AccessToken != token || got.RefreshToken != "opaque!#$&=token" {
			t.Errorf("expected token68 access token and opaque refresh token: %v", err)
		}
	}
}

func TestParseTokenResponseInvalid(t *testing.T) {
	const valid = `{"access_token":"sensitive","token_type":"DPoP","scope":"atproto","sub":"did:web:alice.example"}`
	for _, tt := range []struct {
		name string
		from string
		to   string
	}{
		{"missing access token", "access_token", "ACCESS_TOKEN"},
		{"empty access token", "sensitive", ""},
		{"control in access token", "sensitive", `sensitive\n`},
		{"padding only", "sensitive", "=="},
		{"embedded padding", "sensitive", "sensitive=more"},
		{"leading padding", "sensitive", "=sensitive"},
		{"punctuation", "sensitive", "sensitive!"},
		{"comma", "sensitive", "sensitive,other"},
		{"colon", "sensitive", "sensitive:secret"},
		{"non-ASCII", "sensitive", "sensitiveé"},
		{"duplicate token", "}", `,"access_\u0074oken":"other"}`},
		{"missing token type", "token_type", "TOKEN_TYPE"},
		{"bearer token", "DPoP", "Bearer"},
		{"empty refresh token", "}", `,"refresh_token":""}`},
		{"invalid refresh token", "}", `,"refresh_token":null}`},
		{"null lifetime", "}", `,"expires_in":null}`},
		{"string lifetime", "}", `,"expires_in":"3600"}`},
		{"zero lifetime", "}", `,"expires_in":0}`},
		{"negative lifetime", "}", `,"expires_in":-1}`},
		{"fractional lifetime", "}", `,"expires_in":1.5}`},
		{"lifetime overflow", "}", `,"expires_in":9223372037}`},
		{"duplicate lifetime", "}", `,"expires_in":1,"expires_in":2}`},
		{"missing scope", `"scope"`, `"SCOPE"`},
		{"missing atproto scope", "atproto", "not-atproto"},
		{"missing subject", `"sub"`, `"SUB"`},
		{"invalid DID", "did:web:alice.example", "sensitive-subject"},
		{"error in success body", "}", `,"error":"invalid_grant"}`},
		{"trailing JSON", "}", `} {}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := strings.Replace(valid, tt.from, tt.to, 1)
			got, err := ParseTokenResponse([]byte(data))
			if got != nil || err == nil || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("got tokens %t, error %v; want only a redacted error", got != nil, err)
			}
		})
	}
}
