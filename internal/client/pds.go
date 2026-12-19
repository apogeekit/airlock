package client

import (
	"context"
	"fmt"

	"github.com/apogeekit/airlock/internal/commons"
	"github.com/apogeekit/airlock/internal/model"
)

func (c *Client) fetchProtectedResourceMetadata(
	ctx context.Context,
	pdsURL string,
) (*model.ProtectedResourceMetadata, error) {
	origin, err := commons.ParsePDSOrigin(pdsURL)
	if err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: invalid PDS origin: %w", err)
	}
	expectedResourceURL := origin.String()
	endpoint := commons.BuildEndpointURL(expectedResourceURL, commons.ProtectedResourceMetadataPath)

	data, err := c.fetchOAuthMetadata(ctx, endpoint)
	if err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: %w", err)
	}
	metadata, err := model.ParseProtectedResourceMetadata(data)
	if err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: %w", err)
	}
	if err := metadata.Validate(expectedResourceURL); err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: %w", err)
	}
	return metadata, nil
}
