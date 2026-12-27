package model

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/apogeekit/airlock/internal/commons"
)

type AuthorizationContext struct {
	Identity            Identity
	AuthorizationServer AuthorizationServerMetadata
}

// AuthorizationServerMetadata describes an AT Protocol OAuth authorization server.
// See https://atproto.com/specs/oauth#server-metadata.
type AuthorizationServerMetadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	PushedAuthorizationRequestEndpoint         string   `json:"pushed_authorization_request_endpoint"`
	ScopesSupported                            []string `json:"scopes_supported"`
	PromptValuesSupported                      []string `json:"prompt_values_supported,omitempty"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported"`
	DPoPSigningAlgValuesSupported              []string `json:"dpop_signing_alg_values_supported"`
	AuthorizationResponseISSParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
	RequirePushedAuthorizationRequests         bool     `json:"require_pushed_authorization_requests"`
	ClientIDMetadataDocumentSupported          bool     `json:"client_id_metadata_document_supported"`
	RequireRequestURIRegistration              *bool    `json:"require_request_uri_registration,omitempty"` // Defaults to true when omitted.
}

func (m AuthorizationServerMetadata) clone() AuthorizationServerMetadata {
	m.ScopesSupported = slices.Clone(m.ScopesSupported)
	m.PromptValuesSupported = slices.Clone(m.PromptValuesSupported)
	m.ResponseTypesSupported = slices.Clone(m.ResponseTypesSupported)
	m.GrantTypesSupported = slices.Clone(m.GrantTypesSupported)
	m.CodeChallengeMethodsSupported = slices.Clone(m.CodeChallengeMethodsSupported)
	m.TokenEndpointAuthMethodsSupported = slices.Clone(m.TokenEndpointAuthMethodsSupported)
	m.TokenEndpointAuthSigningAlgValuesSupported = slices.Clone(m.TokenEndpointAuthSigningAlgValuesSupported)
	m.DPoPSigningAlgValuesSupported = slices.Clone(m.DPoPSigningAlgValuesSupported)
	if m.RequireRequestURIRegistration != nil {
		m.RequireRequestURIRegistration = new(*m.RequireRequestURIRegistration)
	}
	return m
}

// ParseAuthorizationServerMetadata decodes and validates AT Protocol OAuth metadata.
func ParseAuthorizationServerMetadata(data []byte) (*AuthorizationServerMetadata, error) {
	var metadata AuthorizationServerMetadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		return nil, fmt.Errorf("authorization server metadata: %w", err)
	}
	if err := metadata.validate(); err != nil {
		return nil, fmt.Errorf("authorization server metadata: %w", err)
	}
	return &metadata, nil
}

func (m AuthorizationServerMetadata) validate() error {
	if err := ValidateAuthorizationServerOrigin(m.Issuer); err != nil {
		return fmt.Errorf("invalid issuer: %w", err)
	}
	for _, endpoint := range []struct {
		field string
		url   string
	}{
		{"authorization_endpoint", m.AuthorizationEndpoint},
		{"token_endpoint", m.TokenEndpoint},
		{"pushed_authorization_request_endpoint", m.PushedAuthorizationRequestEndpoint},
	} {
		if _, err := ParseOAuthHTTPSURL(endpoint.url); err != nil {
			return fmt.Errorf("invalid %s: %w", endpoint.field, err)
		}
	}

	for _, capability := range []struct {
		field    string
		values   []string
		required []string
	}{
		{"scopes_supported", m.ScopesSupported, []string{atprotoScope}},
		{"prompt_values_supported", m.PromptValuesSupported, nil},
		{"response_types_supported", m.ResponseTypesSupported, []string{"code"}},
		{"grant_types_supported", m.GrantTypesSupported, []string{"authorization_code", "refresh_token"}},
		{"code_challenge_methods_supported", m.CodeChallengeMethodsSupported, []string{"S256"}},
		{"token_endpoint_auth_methods_supported", m.TokenEndpointAuthMethodsSupported, []string{"none", "private_key_jwt"}},
		{"token_endpoint_auth_signing_alg_values_supported", m.TokenEndpointAuthSigningAlgValuesSupported, []string{commons.OAuthSigningAlgorithm}},
		{"dpop_signing_alg_values_supported", m.DPoPSigningAlgValuesSupported, []string{commons.OAuthSigningAlgorithm}},
	} {
		for _, required := range capability.required {
			if !slices.Contains(capability.values, required) {
				return fmt.Errorf("%s must include %q", capability.field, required)
			}
		}
		if slices.Contains(capability.values, "") {
			return fmt.Errorf("%s must contain only non-empty strings", capability.field)
		}
	}
	if slices.Contains(m.TokenEndpointAuthSigningAlgValuesSupported, "none") {
		return fmt.Errorf("token_endpoint_auth_signing_alg_values_supported must not include none")
	}

	switch {
	case !m.AuthorizationResponseISSParameterSupported:
		return fmt.Errorf("authorization_response_iss_parameter_supported must be true")
	case !m.RequirePushedAuthorizationRequests:
		return fmt.Errorf("require_pushed_authorization_requests must be true")
	case !m.ClientIDMetadataDocumentSupported:
		return fmt.Errorf("client_id_metadata_document_supported must be true")
	case m.RequireRequestURIRegistration != nil && !*m.RequireRequestURIRegistration:
		return fmt.Errorf("require_request_uri_registration must be true when present")
	}
	return nil
}

// ValidateAuthorizationServerOrigin checks the HTTPS origin used as an AT
// Protocol OAuth issuer.
func ValidateAuthorizationServerOrigin(raw string) error {
	origin, err := ParseOAuthHTTPSURL(raw)
	if err != nil {
		return err
	}
	if origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery {
		return fmt.Errorf("must not contain a path or query")
	}
	if strings.TrimLeft(origin.Port(), "0") == "443" {
		return fmt.Errorf("must not explicitly specify port 443")
	}
	return nil
}

// ParseOAuthHTTPSURL parses an absolute HTTPS URL without credentials or a fragment.
func ParseOAuthHTTPSURL(raw string) (*url.URL, error) {
	if strings.Contains(raw, "#") {
		return nil, fmt.Errorf("must not contain a fragment")
	}
	return parseHTTPSURL(raw)
}

func parseHTTPSURL(raw string) (*url.URL, error) {
	// net/url checks for control characters only before the fragment.
	if !utf8.ValidString(raw) || strings.ContainsFunc(raw, func(r rune) bool {
		return r <= unicode.MaxASCII && (unicode.IsControl(r) || unicode.IsSpace(r) || r == '\\')
	}) {
		return nil, fmt.Errorf("must be a valid HTTPS URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" || u.Hostname() == "" {
		return nil, fmt.Errorf("must be an absolute HTTPS URL with a hostname")
	}
	if u.User != nil {
		return nil, fmt.Errorf("must not contain user information")
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, fmt.Errorf("must not specify an empty port")
	}
	if port := u.Port(); port != "" {
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return nil, fmt.Errorf("must specify a valid port")
		}
	}
	if _, err := url.QueryUnescape(u.RawQuery); err != nil {
		return nil, fmt.Errorf("invalid query: %w", err)
	}
	return u, nil
}

func isVisibleASCII(r rune) bool {
	return r <= unicode.MaxASCII && unicode.IsPrint(r) && !unicode.IsSpace(r)
}
