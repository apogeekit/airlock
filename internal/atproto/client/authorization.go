package client

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/solimaniac/trmnl-atproto/internal/atproto/model"
	httpclient "github.com/solimaniac/trmnl-atproto/internal/client"
)

// AuthorizationClient fetches AT Protocol OAuth authorization server metadata.
type AuthorizationClient struct {
	client *httpclient.Client
}

// NewAuthorizationClient uses the supplied HTTP client to fetch authorization server metadata.
func NewAuthorizationClient(client *httpclient.Client) (*AuthorizationClient, error) {
	if client == nil {
		return nil, errors.New("authorization client requires an HTTP client")
	}
	return &AuthorizationClient{client: client}, nil
}

// FetchAuthorizationServerMetadata accepts an issuer origin with an optional
// root slash and requires the returned issuer to match the origin exactly.
func (a *AuthorizationClient) FetchAuthorizationServerMetadata(
	ctx context.Context,
	issuer string,
) (*model.AuthorizationServerMetadata, error) {
	issuer = strings.TrimSuffix(issuer, "/")
	if err := model.ValidateAuthorizationServerOrigin(issuer); err != nil {
		return nil, fmt.Errorf("fetch authorization server metadata: invalid issuer: %w", err)
	}

	endpoint := model.BuildEndpointURL(issuer, model.AuthorizationServerMetadataPath)
	data, err := fetchOAuthMetadata(ctx, a.client, endpoint)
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
