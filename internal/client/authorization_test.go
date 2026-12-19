package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/apogeekit/airlock/internal/httpclient"
	"github.com/apogeekit/airlock/internal/model"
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
				fmt.Fprint(w, authorizationServerMetadataJSON(issuer))
			}))
			defer server.Close()

			client := newHTTPOnlyTestClient(t, server.Client().Transport)
			metadata, err := client.fetchAuthorizationServerMetadata(context.Background(), server.URL+tt.suffix)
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

func authorizationServerMetadataJSON(issuer string) string {
	return fmt.Sprintf(`{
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
}

func TestFetchAuthorizationServerMetadataRejectsInvalidIssuerBeforeRequest(t *testing.T) {
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected HTTP request")
		return nil, nil
	}))
	for _, issuer := range []string{
		"http://auth.example",
		"https://auth.example:443",
		"https://auth.example:65536",
		"https://auth.example/.well-known/oauth-authorization-server",
		"https://auth.example#",
	} {
		if metadata, err := client.fetchAuthorizationServerMetadata(context.Background(), issuer); err == nil || metadata != nil || !strings.Contains(err.Error(), "invalid issuer") {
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

	client := newHTTPOnlyTestClient(t, server.Client().Transport)
	if metadata, err := client.fetchAuthorizationServerMetadata(context.Background(), server.URL); !errors.Is(err, httpclient.ErrRedirect) || metadata != nil {
		t.Fatalf("got (%+v, %v), want a redirect error", metadata, err)
	}
}

func TestBuildAuthorizationURLAfterPAR(t *testing.T) {
	metadata, err := model.ParseAuthorizationServerMetadata([]byte(authorizationServerMetadataJSON("https://issuer.example")))
	if err != nil {
		t.Fatal(err)
	}
	par, err := model.ParsePARResponse([]byte(parResponseJSON))
	if err != nil {
		t.Fatal(err)
	}
	const clientID = "https://airlock.example/oauth/client-metadata.json"
	got, err := buildAuthorizationURL(metadata.AuthorizationEndpoint, clientID, par.RequestURI)
	if err != nil {
		t.Fatal(err)
	}
	const want = "https://auth.example/authorize" +
		"?client_id=https%3A%2F%2Fairlock.example%2Foauth%2Fclient-metadata.json" +
		"&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc123"
	if got != want {
		t.Errorf("authorization URL = %q, want %q", got, want)
	}
}

func TestBuildAuthorizationURLPreservesQuery(t *testing.T) {
	const (
		endpoint   = "https://login.example:8443/tenant%2Fapp/authorize"
		query      = "?realm=one%20two&flag&realm=three%2Bfour"
		clientID   = "https://app.example/metadata.json?brand=a%2Bb&region=uk"
		requestURI = "urn:example:abc+/=?x=1&state=not-a-parameter%20here"
	)
	raw, err := buildAuthorizationURL(endpoint+query, clientID, requestURI)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, endpoint+"?") {
		t.Errorf("changed the discovered endpoint: %s", raw)
	}
	got, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := url.Values{
		"realm":       {"one two", "three+four"},
		"flag":        {""},
		"client_id":   {clientID},
		"request_uri": {requestURI},
	}
	if values, err := url.ParseQuery(got.RawQuery); err != nil || !reflect.DeepEqual(values, want) {
		t.Errorf("query = (%v, %v), want %v", values, err, want)
	}
}

func TestBuildAuthorizationURLRejectsPushedParameters(t *testing.T) {
	transaction := testPARTransaction(t)
	build := buildPARRequestFactory(transaction, testDPoPKey(t), "alice.example")
	req, err := build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer req.Body.Close()
	if err := req.ParseForm(); err != nil {
		t.Fatal(err)
	}
	for name := range req.PostForm {
		endpoint := "https://auth.example/authorize?" + url.QueryEscape(name) + "=sensitive"
		got, err := buildAuthorizationURL(endpoint, transaction.ClientID, "urn:example:123")
		if got != "" || err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Errorf("endpoint must not supply the pushed parameter %q or expose its value", name)
		}
	}
}

func TestBuildAuthorizationURLRejectsConflictingParameters(t *testing.T) {
	for _, parameter := range []string{
		"client_id", "request_uri=", "request_uri=one&request_uri=two", "cl%69ent_id", "REQUEST_URI",
		"request", "resource", "expires_in=90", "code_verifier=sensitive", "client_secret=sensitive",
		"private_key=sensitive", "dpop_key=sensitive", "dpop_nonce=sensitive", "code=sensitive",
		"access_token=sensitive", "refresh_token=sensitive", "id_token=sensitive",
		"code%5Fverifier=sensitive", "CLIENT_ASSERTION=sensitive",
	} {
		endpoint := "https://auth.example/authorize?realm=one&" + parameter
		got, err := buildAuthorizationURL(endpoint, "https://app.example/metadata.json", "urn:example:123")
		if got != "" || err == nil || strings.Contains(err.Error(), "sensitive") {
			t.Errorf("parameter %q: expected no URL and an error without the parameter value", parameter)
		}
	}
}

func TestBuildAuthorizationURLRejectsInvalidInputs(t *testing.T) {
	const (
		endpoint   = "https://auth.example/authorize"
		clientID   = "https://app.example/metadata.json"
		requestURI = "urn:example:123"
	)
	for _, invalid := range []string{
		"", "/authorize", "http://auth.example/authorize", "https:///authorize",
		"https://user:password@auth.example/authorize", "https://auth.example:65536/authorize",
		endpoint + "#", endpoint + "#fragment", endpoint + "?realm=%zz", endpoint + "?realm=a;state=b",
	} {
		if got, err := buildAuthorizationURL(invalid, clientID, requestURI); err == nil || got != "" {
			t.Errorf("accepted invalid authorization endpoint %q", invalid)
		}
	}
	for _, invalid := range []string{
		"", " ", "client", "http://app.example/metadata.json", "https://app.example/",
		"https://app.example:8443/metadata.json", clientID + "#fragment",
	} {
		if got, err := buildAuthorizationURL(endpoint, invalid, requestURI); err == nil || got != "" {
			t.Errorf("accepted invalid client_id %q", invalid)
		}
	}
	for _, invalid := range []string{"", " ", "urn:example:bad value", requestURI + "\r\n", requestURI + "\x00", "urn:example:é"} {
		if got, err := buildAuthorizationURL(endpoint, clientID, invalid); err == nil || got != "" {
			t.Errorf("accepted invalid request_uri %q", invalid)
		}
	}
}
