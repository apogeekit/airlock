package client

import (
	"net/http"
	"testing"
)

func TestExtractDPoPNonce(t *testing.T) {
	// Commas and percent escapes are part of the opaque value.
	const nonce = "A!#%2F,+/=[]~"
	for _, status := range []int{http.StatusOK, http.StatusBadRequest, http.StatusUnauthorized} {
		resp := &http.Response{StatusCode: status, Header: make(http.Header)}
		resp.Header.Set("DPoP-Nonce", nonce)
		if got, err := extractDPoPNonce(resp); err != nil || got != nonce {
			t.Errorf("status %d: got (%q, %v), want (%q, nil)", status, got, err, nonce)
		}
	}
}

func TestExtractDPoPNonceRejectsInvalidHeaders(t *testing.T) {
	if got, err := extractDPoPNonce(nil); err == nil || got != "" {
		t.Errorf("nil response: got (%q, %v), want empty nonce and an error", got, err)
	}
	for _, values := range [][]string{
		nil, {""}, {"first", "second"}, {"same", "same"},
		{" leading"}, {"trailing "}, {"two tokens"}, {`a"b`}, {`a\b`},
		{"a\tb"}, {"a\nb"}, {"\x00"}, {"\x7f"}, {"café"},
	} {
		resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}
		for _, value := range values {
			resp.Header.Add("DPoP-Nonce", value)
		}
		if got, err := extractDPoPNonce(resp); err == nil || got != "" {
			t.Errorf("DPoP-Nonce %q: got (%q, %v), want empty nonce and an error", values, got, err)
		}
	}
}
