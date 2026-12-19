package client

import (
	"net/http"
	"testing"
)

func TestResourceDPoPError(t *testing.T) {
	for _, tc := range []struct {
		name    string
		headers []string
		want    string
	}{
		{"nonce", []string{`DPoP error="use_dpop_nonce"`}, "use_dpop_nonce"},
		{"token", []string{`dPoP realm="PDS, east", ERROR = invalid_token, algs="ES256"`}, "invalid_token"},
		{"multiple fields", []string{`Bearer error="invalid_token"`, `DPoP error="use_dpop_nonce"`}, "use_dpop_nonce"},
		{"multiple schemes", []string{`Basic abc==, Bearer, DPoP error="invalid_token", Basic realm="PDS"`}, "invalid_token"},
		{"insufficient scope", []string{`DPoP error="insufficient_scope", error_description="use_dpop_nonce"`}, "insufficient_scope"},
		{"bearer only", []string{`Bearer error="use_dpop_nonce"`}, ""},
		{"wrong scheme", []string{`DPoP realm="PDS", Bearer error="invalid_token"`}, ""},
		{"quoted text", []string{`DPoP realm="PDS, error=\"invalid_token\""`}, ""},
		{"nested scheme", []string{`Basic realm="DPoP error=use_dpop_nonce"`}, ""},
		{"duplicate error", []string{`DPoP error="invalid_token", ERROR="use_dpop_nonce"`}, ""},
		{"duplicate field", []string{`DPoP error="invalid_token"`, `DPoP error="invalid_token"`}, ""},
		{"bad quotes", []string{`DPoP error="invalid_token`}, ""},
		{"trailing data", []string{`DPoP error="use_dpop_nonce"oops`}, ""},
		{"missing comma", []string{`DPoP error="invalid_token" scope=atproto`}, ""},
		{"malformed scheme", []string{`DPoP, error="use_dpop_nonce"`}, ""},
		{"missing", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: http.StatusUnauthorized, Header: make(http.Header)}
			for _, header := range tc.headers {
				resp.Header.Add("WWW-Authenticate", header)
			}
			if got := resourceDPoPError(resp); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			resp.StatusCode = http.StatusBadRequest
			if got := resourceDPoPError(resp); got != "" {
				t.Errorf("accepted challenge on 400: %q", got)
			}
		})
	}
}
