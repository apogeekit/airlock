package client

import (
	"context"
	"fmt"
	"strings"

	"github.com/solimaniac/trmnl-atproto/internal/atproto/commons"
	"github.com/solimaniac/trmnl-atproto/internal/atproto/model"
)

func (c *atProtoOAuthClient) FetchAuthorizationServerMetadata(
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
