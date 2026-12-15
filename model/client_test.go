package model

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestNewClientMetadata(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	keyBytes, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("encode public key: %v", err)
	}
	metadata, err := NewClientMetadata(keyBytes, ClientConfig{
		BaseURL: "https://backend.example/",
		Scope:   "atproto",
	})
	if err != nil {
		t.Fatalf("create metadata: %v", err)
	}
	data, err := json.Marshal(metadata)
	if err != nil {
		t.Fatalf("marshal metadata: %v", err)
	}
	if bytes.Contains(data, []byte(`"client_name":`)) {
		t.Error("unnamed client metadata JSON contains client_name, want it omitted")
	}

	var got struct {
		ClientID                    string   `json:"client_id"`
		ApplicationType             string   `json:"application_type"`
		GrantTypes                  []string `json:"grant_types"`
		ResponseTypes               []string `json:"response_types"`
		RedirectURIs                []string `json:"redirect_uris"`
		Scope                       string   `json:"scope"`
		TokenEndpointAuthMethod     string   `json:"token_endpoint_auth_method"`
		TokenEndpointAuthSigningAlg string   `json:"token_endpoint_auth_signing_alg"`
		DPoPBoundAccessTokens       bool     `json:"dpop_bound_access_tokens"`
		JWKS                        struct {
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
	for _, tt := range []struct {
		name string
		got  string
		want string
	}{
		{"application_type", got.ApplicationType, "web"},
		{"scope", got.Scope, "atproto"},
		{"token_endpoint_auth_method", got.TokenEndpointAuthMethod, "private_key_jwt"},
		{"token_endpoint_auth_signing_alg", got.TokenEndpointAuthSigningAlg, "ES256"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("%s = %q, want %q", tt.name, tt.got, tt.want)
			}
		})
	}
	if want := []string{"authorization_code", "refresh_token"}; !slices.Equal(got.GrantTypes, want) {
		t.Errorf("grant_types = %v, want %v", got.GrantTypes, want)
	}
	if want := []string{"code"}; !slices.Equal(got.ResponseTypes, want) {
		t.Errorf("response_types = %v, want %v", got.ResponseTypes, want)
	}
	if !got.DPoPBoundAccessTokens {
		t.Error("dpop_bound_access_tokens = false, want true")
	}
	if len(got.JWKS.Keys) != 1 {
		t.Fatalf("JWKS has %d keys, want 1", len(got.JWKS.Keys))
	}
	publicKey := got.JWKS.Keys[0]
	want := map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"kid": metadata.JWKS.Keys[0].KeyID(),
		"x":   base64.RawURLEncoding.EncodeToString(keyBytes[1:33]),
		"y":   base64.RawURLEncoding.EncodeToString(keyBytes[33:65]),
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

	t.Run("application metadata", func(t *testing.T) {
		config := ClientConfig{
			BaseURL:    "https://backend.example",
			ClientName: "Example App",
			Scope:      "atproto repo:app.bsky.feed.post?action=create",
		}
		metadata, err := NewClientMetadata(keyBytes, config)
		if err != nil {
			t.Fatalf("create metadata: %v", err)
		}
		data, err := json.Marshal(metadata)
		if err != nil {
			t.Fatalf("marshal metadata: %v", err)
		}
		var got struct {
			ClientName string `json:"client_name"`
			Scope      string `json:"scope"`
		}
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatalf("decode metadata JSON: %v", err)
		}
		if got.ClientName != config.ClientName {
			t.Errorf("client_name = %q, want %q", got.ClientName, config.ClientName)
		}
		if got.Scope != config.Scope {
			t.Errorf("scope = %q, want %q", got.Scope, config.Scope)
		}
	})
}

func TestClientMetadataValidateForAuthorization(t *testing.T) {
	key, err := getSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := NewClientMetadata(publicKey, ClientConfig{
		BaseURL: "https://backend.example",
		Scope:   "atproto",
	})
	if err != nil {
		t.Fatal(err)
	}
	// The required values need not be first or the only ones advertised.
	metadata.GrantTypes = []string{"refresh_token", "authorization_code"}
	metadata.ResponseTypes = []string{"other", "code"}
	if err := metadata.ValidateForAuthorization(key); err != nil {
		t.Fatalf("valid metadata rejected: %v", err)
	}

	for _, tt := range []struct {
		field  string
		change func(*ClientMetadata)
	}{
		{"dpop_bound_access_tokens", func(m *ClientMetadata) { m.DPoPBoundAccessTokens = false }},
		{"token_endpoint_auth_method", func(m *ClientMetadata) { m.TokenEndpointAuthMethod = "none" }},
		{"grant_types", func(m *ClientMetadata) { m.GrantTypes = []string{"refresh_token"} }},
		{"response_types", func(m *ClientMetadata) { m.ResponseTypes = []string{"token"} }},
	} {
		t.Run(tt.field, func(t *testing.T) {
			invalid := *metadata
			tt.change(&invalid)
			if err := invalid.ValidateForAuthorization(key); err == nil || !strings.Contains(err.Error(), tt.field) {
				t.Fatalf("ValidateForAuthorization = %v, want an error for %s", err, tt.field)
			}
		})
	}
}

func TestNewClientMetadataBaseURL(t *testing.T) {
	key, err := getSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	keyBytes, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("path prefix", func(t *testing.T) {
		metadata, err := NewClientMetadata(keyBytes, ClientConfig{
			BaseURL: "https://backend.example/app%3Fname/",
			Scope:   "atproto",
		})
		if err != nil {
			t.Fatal(err)
		}
		if want := "https://backend.example/app%3Fname/oauth/client-metadata.json"; metadata.ClientID != want {
			t.Errorf("client ID = %q, want %q", metadata.ClientID, want)
		}
		if want := []string{"https://backend.example/app%3Fname/oauth/callback"}; !slices.Equal(metadata.RedirectURIs, want) {
			t.Errorf("redirect URIs = %v, want %v", metadata.RedirectURIs, want)
		}
	})

	for _, tt := range []struct {
		name    string
		baseURL string
	}{
		{"missing", ""},
		{"relative", "/app"},
		{"missing hostname", "https:///app"},
		{"HTTP", "http://backend.example"},
		{"explicit port", "https://backend.example:8443"},
		{"user information", "https://user@backend.example"},
		{"fragment", "https://backend.example/app#"},
		{"query", "https://backend.example/app?tenant=demo"},
		{"empty query", "https://backend.example/app?"},
		{"dot segment", "https://backend.example/%2e%2e"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewClientMetadata(keyBytes, ClientConfig{BaseURL: tt.baseURL, Scope: "atproto"})
			if got != nil || err == nil || !strings.Contains(err.Error(), "base URL") {
				t.Fatalf("NewClientMetadata = (%+v, %v), want nil metadata and a base URL error", got, err)
			}
		})
	}
}

func TestNewClientMetadataScope(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	keyBytes, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("encode public key: %v", err)
	}

	for _, tt := range []struct {
		name    string
		scope   string
		wantErr string
	}{
		{"sign-in only", "atproto", ""},
		{"generic", "transition:generic atproto", ""},
		{"chat with generic", "atproto transition:chat.bsky transition:generic", ""},
		{"email without generic", "atproto transition:email", ""},
		{"visible ASCII boundaries", "atproto !~", ""},
		{"missing scope", "", "scope is required"},
		{"missing atproto", "transition:generic", `must include "atproto"`},
		{"atproto must be an exact token", "not-atproto", `must include "atproto"`},
		{"atproto is case-sensitive", "ATProto", `must include "atproto"`},
		{"chat without generic", "atproto transition:chat.bsky", "transition:chat.bsky requires transition:generic"},
		{"tab delimiter", "atproto\ttransition:generic", "invalid scope token"},
		{"repeated spaces", "atproto  transition:generic", "invalid scope token"},
		{"trailing space", "atproto ", "invalid scope token"},
		{"ASCII delete", "atproto repo:\x7f", "invalid scope token"},
		{"non-ASCII", "atproto repo:québec.example.post", "invalid scope token"},
		{"double quotes", `atproto "transition:generic"`, "invalid scope token"},
		{"backslash", `atproto repo:example\post`, "invalid scope token"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewClientMetadata(keyBytes, ClientConfig{BaseURL: "https://backend.example", Scope: tt.scope})
			if tt.wantErr != "" {
				if got != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("NewClientMetadata = (%+v, %v), want nil metadata and error containing %q", got, err, tt.wantErr)
				}
			} else if err != nil || got == nil || got.Scope != tt.scope {
				t.Fatalf("NewClientMetadata = (%+v, %v), want metadata with scope %q", got, err, tt.scope)
			}
		})
	}
}

func TestProtectedResourceMetadataValidate(t *testing.T) {
	for _, tt := range []struct {
		name     string
		resource string
		expected string
		wantErr  bool
	}{
		{name: "matching origin", resource: "https://resource.example", expected: "https://resource.example"},
		{name: "matching path and query", resource: "https://resource.example:8443/path?key=value", expected: "https://resource.example:8443/path?key=value"},
		{name: "different host", resource: "https://resource.example", expected: "https://other.example", wantErr: true},
		{name: "different path", resource: "https://resource.example/path", expected: "https://resource.example/other", wantErr: true},
		{name: "different query", resource: "https://resource.example?key=value", expected: "https://resource.example?key=other", wantErr: true},
		{name: "trailing slash", resource: "https://resource.example/", expected: "https://resource.example", wantErr: true},
		{name: "explicit default port", resource: "https://resource.example:443", expected: "https://resource.example", wantErr: true},
		{name: "host case", resource: "https://RESOURCE.example", expected: "https://resource.example", wantErr: true},
		{name: "empty expected URL", resource: "https://resource.example", wantErr: true},
		{name: "empty resource", wantErr: true},
		{name: "relative URL", resource: "/path", expected: "/path", wantErr: true},
		{name: "HTTP URL", resource: "http://resource.example", expected: "http://resource.example", wantErr: true},
		{name: "missing hostname", resource: "https:///path", expected: "https:///path", wantErr: true},
		{name: "invalid escape", resource: "https://resource.example/%zz", expected: "https://resource.example/%zz", wantErr: true},
		{name: "fragment", resource: "https://resource.example#fragment", expected: "https://resource.example#fragment", wantErr: true},
		{name: "empty fragment", resource: "https://resource.example#", expected: "https://resource.example#", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			metadata := ProtectedResourceMetadata{Resource: tt.resource}
			if err := metadata.Validate(tt.expected); (err != nil) != tt.wantErr {
				t.Errorf("Validate(%q) = %v, want error: %v", tt.expected, err, tt.wantErr)
			}
		})
	}
}

func TestParseProtectedResourceMetadata(t *testing.T) {
	metadata, err := ParseProtectedResourceMetadata([]byte(`{"resource":"https://resource.example","authorization_servers":["https://auth.example"]}`))
	if err != nil {
		t.Fatalf("parse metadata: %v", err)
	}
	if metadata.Resource != "https://resource.example" {
		t.Errorf("resource = %q, want %q", metadata.Resource, "https://resource.example")
	}
	want := []string{"https://auth.example"}
	if !slices.Equal(metadata.AuthorizationServers, want) {
		t.Errorf("authorization servers = %v, want %v", metadata.AuthorizationServers, want)
	}
}

func TestParseProtectedResourceMetadataAuthorizationServerCount(t *testing.T) {
	for _, data := range []string{
		`{"resource":"https://resource.example"}`,
		`{"resource":"https://resource.example","authorization_servers":null}`,
		`{"resource":"https://resource.example","authorization_servers":[]}`,
		`{"resource":"https://resource.example","authorization_servers":["https://auth.example","https://other.example"]}`,
	} {
		t.Run(data, func(t *testing.T) {
			metadata, err := ParseProtectedResourceMetadata([]byte(data))
			if err == nil || metadata != nil {
				t.Fatalf("got (%v, %v), want nil metadata and an error", metadata, err)
			}
		})
	}
}

func TestParseProtectedResourceMetadataValidURL(t *testing.T) {
	for _, address := range []string{
		"https://auth.example",
		"https://auth.example:8443",
		"https://[::1]:8443",
	} {
		t.Run(address, func(t *testing.T) {
			data, err := json.Marshal(ProtectedResourceMetadata{Resource: "https://resource.example", AuthorizationServers: []string{address}})
			if err != nil {
				t.Fatalf("marshal metadata: %v", err)
			}
			metadata, err := ParseProtectedResourceMetadata(data)
			if err != nil {
				t.Fatalf("parse metadata: %v", err)
			}
			if metadata.AuthorizationServers[0] != address {
				t.Errorf("authorization server = %q, want %q", metadata.AuthorizationServers[0], address)
			}
		})
	}
}

func TestParseProtectedResourceMetadataInvalidURL(t *testing.T) {
	for _, address := range []string{
		"",
		"auth.example",
		"/relative/path",
		"//auth.example",
		"https:",
		"https:///path",
		"https://auth.example/%zz",
		"http://auth.example",
		"https://:8443",
		"https://user@auth.example",
		"https://user:password@auth.example",
		"https://auth.example/",
		"https://auth.example/path",
		"https://auth.example?key=value",
		"https://auth.example?",
		"https://auth.example#fragment",
		"https://auth.example:443",
	} {
		t.Run(address, func(t *testing.T) {
			data, err := json.Marshal(ProtectedResourceMetadata{Resource: "https://resource.example", AuthorizationServers: []string{address}})
			if err != nil {
				t.Fatalf("marshal metadata: %v", err)
			}
			metadata, err := ParseProtectedResourceMetadata(data)
			if err == nil || metadata != nil {
				t.Fatalf("got (%v, %v), want nil metadata and an error", metadata, err)
			}
		})
	}
}

func TestParseProtectedResourceMetadataResource(t *testing.T) {
	for _, address := range []string{
		"https://resource.example",
		"https://resource.example/",
		"https://resource.example/path",
		"https://resource.example:443/path",
		"https://resource.example:8443/path",
		"https://[::1]:8443/path",
		"https://resource.example/path?key=value",
		"https://resource.example?",
		"https://resource.example/path%23part",
		"https://resource.example?key=%23value",
	} {
		t.Run(address, func(t *testing.T) {
			data, err := json.Marshal(ProtectedResourceMetadata{
				Resource: address, AuthorizationServers: []string{"https://auth.example"},
			})
			if err != nil {
				t.Fatalf("marshal metadata: %v", err)
			}
			metadata, err := ParseProtectedResourceMetadata(data)
			if err != nil {
				t.Fatalf("parse metadata: %v", err)
			}
			if metadata.Resource != address {
				t.Errorf("resource = %q, want %q", metadata.Resource, address)
			}
		})
	}
}

func TestParseProtectedResourceMetadataInvalidResource(t *testing.T) {
	for _, resource := range []any{
		nil,
		123,
		"",
		"resource.example",
		"/relative/path",
		"//resource.example",
		"https:",
		"https:resource.example",
		"https:///path",
		"http://resource.example",
		"https://:8443",
		"https://resource.example/%zz",
		"https://resource.example:invalid",
		"https://resource.example#fragment",
		"https://resource.example#",
		"https://resource.example/path?key=value#fragment",
	} {
		data, err := json.Marshal(map[string]any{
			"resource": resource, "authorization_servers": []string{"https://auth.example"},
		})
		if err != nil {
			t.Fatalf("marshal metadata: %v", err)
		}
		t.Run(string(data), func(t *testing.T) {
			metadata, err := ParseProtectedResourceMetadata(data)
			if err == nil || metadata != nil {
				t.Fatalf("got (%v, %v), want nil metadata and an error", metadata, err)
			}
		})
	}
	t.Run("missing resource", func(t *testing.T) {
		metadata, err := ParseProtectedResourceMetadata([]byte(`{"authorization_servers":["https://auth.example"]}`))
		if err == nil || metadata != nil {
			t.Fatalf("got (%v, %v), want nil metadata and an error", metadata, err)
		}
	})
}

func TestParseProtectedResourceMetadataInvalidJSON(t *testing.T) {
	for _, data := range []string{``, `{`, `{"authorization_servers":123}`} {
		t.Run(data, func(t *testing.T) {
			metadata, err := ParseProtectedResourceMetadata([]byte(data))
			if err == nil || metadata != nil {
				t.Fatalf("got (%v, %v), want nil metadata and an error", metadata, err)
			}
		})
	}
}
