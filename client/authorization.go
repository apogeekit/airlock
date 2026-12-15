package client

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/apogeekit/airlock/commons"
	"github.com/apogeekit/airlock/model"
)

// The discovered endpoint can supply routing parameters, but not OAuth fields.
var reservedAuthorizationParams = map[string]bool{
	// Browser redirect and pushed authorization request.
	"client_id":             true,
	"request_uri":           true,
	"redirect_uri":          true,
	"response_type":         true,
	"scope":                 true,
	"state":                 true,
	"login_hint":            true,
	"code_challenge":        true,
	"code_challenge_method": true,
	"client_assertion":      true,
	"client_assertion_type": true,

	// Other authorization request parameters.
	"request":               true,
	"response_mode":         true,
	"resource":              true,
	"authorization_details": true,
	"id_token_hint":         true,
	"prompt":                true,
	"nonce":                 true,
	"dpop_jkt":              true,

	// Credentials and response fields.
	"code_verifier": true,
	"client_secret": true,
	"private_key":   true,
	"dpop_key":      true,
	"dpop_nonce":    true,
	"code":          true,
	"access_token":  true,
	"refresh_token": true,
	"id_token":      true,
	"expires_in":    true,
}

func (c *atProtoOAuthClient) fetchAuthorizationServerMetadata(
	ctx context.Context,
	issuer string,
) (*model.AuthorizationServerMetadata, error) {
	issuer = strings.TrimSuffix(issuer, "/")
	if err := model.ValidateAuthorizationServerOrigin(issuer); err != nil {
		return nil, fmt.Errorf("fetch authorization server metadata: invalid issuer: %w", err)
	}

	endpoint := commons.BuildEndpointURL(issuer, commons.AuthorizationServerMetadataPath)
	data, err := c.fetchOAuthMetadata(ctx, endpoint)
	if err != nil {
		return nil, fmt.Errorf("fetch authorization server metadata: %w", err)
	}
	metadata, err := model.ParseAuthorizationServerMetadata(data)
	if err != nil {
		return nil, fmt.Errorf("fetch authorization server metadata: %w", err)
	}
	if metadata.Issuer != issuer {
		return nil, fmt.Errorf("fetch authorization server metadata: issuer %q does not match expected issuer %q", metadata.Issuer, issuer)
	}
	return metadata, nil
}

// buildAuthorizationURL adds only the two post-PAR parameters to the discovered
// authorization endpoint. The request_uri is an opaque reference, not a URL to fetch.
func buildAuthorizationURL(
	authorizationEndpoint string,
	clientID string,
	requestURI string,
) (string, error) {
	endpoint, err := model.ParseOAuthHTTPSURL(authorizationEndpoint)
	if err != nil {
		return "", errors.New("build authorization URL: invalid authorization endpoint")
	}
	if err := model.ValidateConfidentialClientID(clientID); err != nil {
		return "", errors.New("build authorization URL: invalid client_id")
	}
	if err := model.ValidatePARRequestURI(requestURI); err != nil {
		return "", fmt.Errorf("build authorization URL: %w", err)
	}

	// URL.Query silently drops malformed parameters, which can hide conflicts.
	query, err := url.ParseQuery(endpoint.RawQuery)
	if err != nil {
		return "", errors.New("build authorization URL: invalid authorization endpoint query")
	}
	for name := range query {
		if reservedAuthorizationParams[strings.ToLower(name)] {
			return "", fmt.Errorf("build authorization URL: conflicting parameter %q", name)
		}
	}

	query.Set("client_id", clientID)
	query.Set("request_uri", requestURI)
	endpoint.RawQuery = query.Encode()
	return endpoint.String(), nil
}
