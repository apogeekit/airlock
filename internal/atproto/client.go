package atproto

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

type ClientMetadata struct {
	ClientID                    string   `json:"client_id"`
	ClientName                  string   `json:"client_name"`
	ApplicationType             string   `json:"application_type"`
	GrantTypes                  []string `json:"grant_types"`
	ResponseTypes               []string `json:"response_types"`
	RedirectURIs                []string `json:"redirect_uris"`
	Scope                       string   `json:"scope"`
	TokenEndpointAuthMethod     string   `json:"token_endpoint_auth_method"`
	TokenEndpointAuthSigningAlg string   `json:"token_endpoint_auth_signing_alg"`
	DPoPBoundAccessTokens       bool     `json:"dpop_bound_access_tokens"`
	JWKS                        JWKS     `json:"jwks"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// NewClientMetadata builds OAuth metadata using an uncompressed SEC 1 P-256 public key.
func NewClientMetadata(
	baseURL string,
	publicKeySEC1 []byte,
) (*ClientMetadata, error) {
	jwk, err := PublicJWK(publicKeySEC1)
	if err != nil {
		return nil, fmt.Errorf("client metadata: %w", err)
	}

	baseURL = strings.TrimRight(baseURL, "/")
	return &ClientMetadata{
		ClientID:                    baseURL + "/oauth/client-metadata.json",
		ClientName:                  "TRMNL ATProto",
		ApplicationType:             "web",
		GrantTypes:                  []string{"authorization_code", "refresh_token"},
		ResponseTypes:               []string{"code"},
		RedirectURIs:                []string{baseURL + "/oauth/callback"},
		Scope:                       "atproto",
		TokenEndpointAuthMethod:     "private_key_jwt",
		TokenEndpointAuthSigningAlg: "ES256",
		DPoPBoundAccessTokens:       true,
		JWKS:                        JWKS{Keys: []JWK{*jwk}},
	}, nil
}

// References:
// https://www.rfc-editor.org/info/rfc9728/
// https://atproto.com/specs/oauth#server-metadata
type ProtectedResourceMetadata struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
}

// Validate checks the resource URL and requires an exact match with the expected
// resource URL, without URL normalization.
func (m ProtectedResourceMetadata) Validate(expectedResourceURL string) error {
	if err := validateResourceURL(m.Resource); err != nil {
		return err
	}
	if m.Resource != expectedResourceURL {
		return fmt.Errorf("protected resource metadata: resource URL %q does not match expected resource URL %q", m.Resource, expectedResourceURL)
	}
	return nil
}

func validateResourceURL(resource string) error {
	resourceURL, err := url.Parse(resource)
	if err != nil {
		return fmt.Errorf("protected resource metadata: invalid resource URL: %w", err)
	}
	if resourceURL.Scheme != "https" || resourceURL.Hostname() == "" {
		return fmt.Errorf("protected resource metadata: resource must be an HTTPS URL with a hostname")
	}
	if strings.Contains(resource, "#") {
		return fmt.Errorf("protected resource metadata: resource URL must not contain a fragment")
	}
	return nil
}

func ParseProtectedResourceMetadata(
	data []byte,
) (*ProtectedResourceMetadata, error) {
	var metadata ProtectedResourceMetadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		return nil, fmt.Errorf("protected resource metadata: %w", err)
	}
	if err := validateResourceURL(metadata.Resource); err != nil {
		return nil, err
	}
	if len(metadata.AuthorizationServers) != 1 {
		return nil, fmt.Errorf("protected resource metadata: expected exactly one authorization server, got %d", len(metadata.AuthorizationServers))
	}
	serverURL, err := url.Parse(metadata.AuthorizationServers[0])
	if err != nil {
		return nil, fmt.Errorf("protected resource metadata: invalid authorization server URL: %w", err)
	}
	if serverURL.Scheme != "https" || serverURL.Hostname() == "" {
		return nil, fmt.Errorf("protected resource metadata: authorization server must be an HTTPS URL with a hostname")
	}
	if serverURL.User != nil || serverURL.Path != "" || serverURL.RawQuery != "" || serverURL.Fragment != "" || serverURL.ForceQuery {
		return nil, fmt.Errorf("protected resource metadata: authorization server URL must not contain user information, a path, a query, or a fragment")
	}
	if serverURL.Port() == "443" {
		return nil, fmt.Errorf("protected resource metadata: authorization server URL must not explicitly specify port 443")
	}
	return &metadata, nil
}
