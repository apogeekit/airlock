package model

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const authorizationServerMetadataDocument = `{
	"issuer": "https://auth.example:8443",
	"authorization_endpoint": "https://login.example/authorize?realm=atproto",
	"token_endpoint": "https://auth.example:8443/token",
	"pushed_authorization_request_endpoint": "https://auth.example:8443/par",
	"scopes_supported": ["atproto", "transition:generic"],
	"response_types_supported": ["code"],
	"grant_types_supported": ["authorization_code", "refresh_token"],
	"code_challenge_methods_supported": ["S256"],
	"token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
	"token_endpoint_auth_signing_alg_values_supported": ["ES256"],
	"dpop_signing_alg_values_supported": ["ES256", "RS256"],
	"authorization_response_iss_parameter_supported": true,
	"require_pushed_authorization_requests": true,
	"client_id_metadata_document_supported": true,
	"example_extension": {"enabled": true}
}`

func TestParseAuthorizationServerMetadata(t *testing.T) {
	metadata, err := ParseAuthorizationServerMetadata([]byte(authorizationServerMetadataDocument))
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Issuer != "https://auth.example:8443" || metadata.AuthorizationEndpoint != "https://login.example/authorize?realm=atproto" {
		t.Errorf("unexpected issuer or authorization endpoint: %+v", metadata)
	}
	if !slices.Equal(metadata.DPoPSigningAlgValuesSupported, []string{"ES256", "RS256"}) {
		t.Errorf("unexpected DPoP algorithms: %v", metadata.DPoPSigningAlgValuesSupported)
	}
}

func TestParseAuthorizationServerMetadataInvalidFields(t *testing.T) {
	for _, tt := range []struct {
		name  string
		field string
		value string
	}{
		{"issuer with path", "issuer", `"https://auth.example/tenant"`},
		{"issuer with root slash", "issuer", `"https://auth.example/"`},
		{"issuer with query", "issuer", `"https://auth.example?"`},
		{"issuer with empty fragment", "issuer", `"https://auth.example#"`},
		{"issuer with default port", "issuer", `"https://auth.example:443"`},
		{"relative authorization endpoint", "authorization_endpoint", `"/authorize"`},
		{"insecure token endpoint", "token_endpoint", `"http://auth.example/token"`},
		{"PAR endpoint has credentials", "pushed_authorization_request_endpoint", `"https://user@auth.example/par"`},
		{"PAR endpoint has an invalid query escape", "pushed_authorization_request_endpoint", `"https://auth.example/par?realm=%zz"`},
		{"missing PAR endpoint", "pushed_authorization_request_endpoint", ""},
		{"missing atproto scope", "scopes_supported", `["transition:generic"]`},
		{"scope list has wrong type", "scopes_supported", `"atproto"`},
		{"scope list contains null", "scopes_supported", `["atproto",null]`},
		{"missing code response type", "response_types_supported", `["token"]`},
		{"missing refresh grant", "grant_types_supported", `["authorization_code"]`},
		{"missing S256", "code_challenge_methods_supported", `["plain"]`},
		{"missing private key JWT", "token_endpoint_auth_methods_supported", `["none"]`},
		{"missing public client support", "token_endpoint_auth_methods_supported", `["private_key_jwt"]`},
		{"unsigned client assertions", "token_endpoint_auth_signing_alg_values_supported", `["ES256","none"]`},
		{"missing ES256 client assertions", "token_endpoint_auth_signing_alg_values_supported", `["RS256"]`},
		{"missing ES256 for DPoP", "dpop_signing_alg_values_supported", `["RS256"]`},
		{"missing issuer response support", "authorization_response_iss_parameter_supported", ""},
		{"PAR optional", "require_pushed_authorization_requests", "false"},
		{"missing client ID metadata support", "client_id_metadata_document_supported", ""},
		{"request URI registration optional", "require_request_uri_registration", "false"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var document map[string]json.RawMessage
			if err := json.Unmarshal([]byte(authorizationServerMetadataDocument), &document); err != nil {
				t.Fatal(err)
			}
			if tt.value == "" {
				delete(document, tt.field)
			} else {
				document[tt.field] = json.RawMessage(tt.value)
			}
			data, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			if metadata, err := ParseAuthorizationServerMetadata(data); err == nil || metadata != nil || !strings.Contains(err.Error(), tt.field) {
				t.Fatalf("got (%+v, %v), want an error for %s", metadata, err, tt.field)
			}
		})
	}
}
