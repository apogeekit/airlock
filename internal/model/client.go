package model

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/apogeekit/airlock/internal/commons"
)

const atprotoScope = "atproto"

type ClientMetadata struct {
	ClientID                    string   `json:"client_id"`
	ClientName                  string   `json:"client_name,omitempty"`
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

// ClientConfig supplies the application-specific fields for client metadata.
type ClientConfig struct {
	BaseURL    string // Absolute HTTPS URL prefix with no port, user info, query, or fragment.
	ClientName string
	Scope      string // Space-separated OAuth scopes, including "atproto".
}

// NewClientMetadata builds OAuth metadata using an uncompressed SEC 1 P-256 public key.
func NewClientMetadata(publicKeySEC1 []byte, config ClientConfig) (*ClientMetadata, error) {
	if err := validateClientScope(config.Scope); err != nil {
		return nil, fmt.Errorf("client metadata: %w", err)
	}
	if strings.Contains(config.BaseURL, "?") {
		return nil, errors.New("client metadata: base URL must not contain a query")
	}
	baseURL := strings.TrimRight(config.BaseURL, "/")
	clientID := baseURL + "/oauth/client-metadata.json"
	if err := ValidateConfidentialClientID(clientID); err != nil {
		return nil, fmt.Errorf("client metadata: invalid base URL: %w", err)
	}

	jwk, err := PublicJWK(publicKeySEC1)
	if err != nil {
		return nil, fmt.Errorf("client metadata: %w", err)
	}
	return &ClientMetadata{
		ClientID:                    clientID,
		ClientName:                  config.ClientName,
		ApplicationType:             "web",
		GrantTypes:                  []string{"authorization_code", "refresh_token"},
		ResponseTypes:               []string{"code"},
		RedirectURIs:                []string{baseURL + "/oauth/callback"},
		Scope:                       config.Scope,
		TokenEndpointAuthMethod:     "private_key_jwt",
		TokenEndpointAuthSigningAlg: commons.OAuthSigningAlgorithm,
		DPoPBoundAccessTokens:       true,
		JWKS:                        JWKS{Keys: []JWK{*jwk}},
	}, nil
}

// ValidateConfidentialClientID checks the client metadata URL used by a confidential client.
func ValidateConfidentialClientID(raw string) error {
	u, err := ParseOAuthHTTPSURL(raw)
	if err != nil {
		return err
	}
	if u.Port() != "" {
		return errors.New("must not include a port")
	}
	path := u.EscapedPath()
	if path == "" || path == "/" {
		return errors.New("must have a non-root metadata document path")
	}
	for segment := range strings.SplitSeq(path, "/") {
		decoded, _ := url.PathUnescape(segment) // EscapedPath returns valid escapes.
		if decoded == "." || decoded == ".." {
			return errors.New("must not contain dot path segments")
		}
	}
	return nil
}

// ValidateForAuthorization checks the metadata used to start a web login and
// verifies that the client's JWKS advertises the configured signing key.
func (m ClientMetadata) ValidateForAuthorization(signingKey *ecdsa.PrivateKey) error {
	if err := ValidateConfidentialClientID(m.ClientID); err != nil {
		return fmt.Errorf("invalid client ID: %w", err)
	}
	if len(m.RedirectURIs) == 0 {
		return errors.New("a redirect URI is required")
	}
	if _, err := ParseOAuthHTTPSURL(m.RedirectURIs[0]); err != nil {
		return fmt.Errorf("invalid redirect URI: %w", err)
	}
	if err := validateClientScope(m.Scope); err != nil {
		return err
	}
	switch {
	case !m.DPoPBoundAccessTokens:
		return errors.New("dpop_bound_access_tokens must be true")
	case m.TokenEndpointAuthMethod != "private_key_jwt":
		return errors.New(`token_endpoint_auth_method must be "private_key_jwt"`)
	case !slices.Contains(m.GrantTypes, "authorization_code"):
		return errors.New(`grant_types must include "authorization_code"`)
	case !slices.Contains(m.ResponseTypes, "code"):
		return errors.New(`response_types must include "code"`)
	}
	if err := validateES256Key(signingKey); err != nil {
		return fmt.Errorf("invalid client signing key: %w", err)
	}
	jwk, err := signingKeyJWK(signingKey)
	if err != nil {
		return err
	}
	if !slices.Contains(m.JWKS.Keys, *jwk) {
		return errors.New("client signing key is not advertised in the client's JWKS")
	}
	return nil
}

// ValidateRequestedScope checks that the requested scopes are valid and
// declared in the client's metadata.
func (m ClientMetadata) ValidateRequestedScope(scope string) error {
	if err := validateClientScope(scope); err != nil {
		return err
	}
	declared := strings.Split(m.Scope, " ")
	for token := range strings.SplitSeq(scope, " ") {
		if !slices.Contains(declared, token) {
			return fmt.Errorf("requested scope %q is not declared in client metadata", token)
		}
	}
	return nil
}

// An OAuth scope-token is one or more NQCHARs (RFC 6749 §3.3).
func isScopeToken(token string) bool {
	return token != "" && !strings.ContainsFunc(token, func(r rune) bool {
		return !isVisibleASCII(r) || r == '"' || r == '\\'
	})
}

func validateClientScope(scope string) error {
	if scope == "" {
		return fmt.Errorf("scope is required")
	}
	tokens := strings.Split(scope, " ")
	for _, token := range tokens {
		if !isScopeToken(token) {
			return fmt.Errorf("invalid scope token %q", token)
		}
	}
	if !slices.Contains(tokens, atprotoScope) {
		return fmt.Errorf("scope must include %q", atprotoScope)
	}
	if slices.Contains(tokens, "transition:chat.bsky") && !slices.Contains(tokens, "transition:generic") {
		return fmt.Errorf("transition:chat.bsky requires transition:generic")
	}
	return nil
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
	if err := ValidateAuthorizationServerOrigin(metadata.AuthorizationServers[0]); err != nil {
		return nil, fmt.Errorf("protected resource metadata: invalid authorization server URL: %w", err)
	}
	return &metadata, nil
}
