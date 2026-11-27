package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	httpclient "github.com/solimaniac/trmnl-atproto/internal/client"
)

func TestFetchAuthorizationServerMetadata(t *testing.T) {
	for _, tt := range []struct {
		name           string
		suffix         string
		responseIssuer string
	}{
		{name: "matching issuer"},
		{name: "origin with root slash", suffix: "/"},
		{name: "issuer mismatch", responseIssuer: "https://other.example"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/.well-known/oauth-authorization-server" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.RequestURI())
				}
				if got := r.Header.Get("Accept"); got != "application/json" {
					t.Errorf("Accept = %q, want application/json", got)
				}
				issuer := tt.responseIssuer
				if issuer == "" {
					issuer = "https://" + r.Host
				}
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				fmt.Fprintf(w, `{
					"issuer": %q,
					"authorization_endpoint": "https://auth.example/authorize",
					"token_endpoint": "https://auth.example/token",
					"pushed_authorization_request_endpoint": "https://auth.example/par",
					"scopes_supported": ["atproto"],
					"response_types_supported": ["code"],
					"grant_types_supported": ["authorization_code", "refresh_token"],
					"code_challenge_methods_supported": ["S256"],
					"token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
					"token_endpoint_auth_signing_alg_values_supported": ["ES256"],
					"dpop_signing_alg_values_supported": ["ES256"],
					"authorization_response_iss_parameter_supported": true,
					"require_pushed_authorization_requests": true,
					"client_id_metadata_document_supported": true,
					"require_request_uri_registration": true
				}`, issuer)
			}))
			defer server.Close()

			client := AuthorizationClient{client: httpclient.NewHttpClient(server.Client().Transport)}
			metadata, err := client.FetchAuthorizationServerMetadata(context.Background(), server.URL+tt.suffix)
			if tt.responseIssuer != "" {
				if err == nil || metadata != nil || !strings.Contains(err.Error(), "does not match expected issuer") {
					t.Fatalf("got (%+v, %v), want an issuer mismatch", metadata, err)
				}
				return
			}
			if err != nil || metadata == nil || metadata.Issuer != server.URL {
				t.Fatalf("got (%+v, %v), want metadata for %s", metadata, err, server.URL)
			}
		})
	}
}

func TestFetchAuthorizationServerMetadataRejectsInvalidIssuerBeforeRequest(t *testing.T) {
	client := AuthorizationClient{client: httpclient.NewHttpClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected HTTP request")
		return nil, nil
	}))}
	for _, issuer := range []string{
		"http://auth.example",
		"https://auth.example:443",
		"https://auth.example:65536",
		"https://auth.example/.well-known/oauth-authorization-server",
		"https://auth.example#",
	} {
		if metadata, err := client.FetchAuthorizationServerMetadata(context.Background(), issuer); err == nil || metadata != nil || !strings.Contains(err.Error(), "invalid issuer") {
			t.Errorf("issuer %q: got (%+v, %v), want an invalid issuer error", issuer, metadata, err)
		}
	}
}

func TestFetchAuthorizationServerMetadataRejectsRedirect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/oauth-authorization-server" {
			t.Errorf("followed redirect to %s", r.URL.Path)
			return
		}
		http.Redirect(w, r, "/redirected", http.StatusFound)
	}))
	defer server.Close()

	client := AuthorizationClient{client: httpclient.NewHttpClient(server.Client().Transport)}
	if metadata, err := client.FetchAuthorizationServerMetadata(context.Background(), server.URL); !errors.Is(err, httpclient.ErrRedirect) || metadata != nil {
		t.Fatalf("got (%+v, %v), want a redirect error", metadata, err)
	}
}
