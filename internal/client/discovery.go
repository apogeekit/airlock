package client

import (
	"context"
	"fmt"

	"github.com/apogeekit/airlock/internal/model"
)

func (c *Client) Discover(ctx context.Context, handle string) (*model.AuthorizationContext, error) {
	identity, err := c.ResolveIdentity(ctx, handle)
	if err != nil {
		return nil, fmt.Errorf("discover authorization for %q: %w", handle, err)
	}

	resource, err := c.fetchProtectedResourceMetadata(ctx, identity.PDS)
	if err != nil {
		return nil, fmt.Errorf("discover authorization for %q: %w", handle, err)
	}

	// fetchProtectedResourceMetadata validates that exactly one issuer is advertised.
	server, err := c.fetchAuthorizationServerMetadata(ctx, resource.AuthorizationServers[0])
	if err != nil {
		return nil, fmt.Errorf("discover authorization for %q: %w", handle, err)
	}

	return &model.AuthorizationContext{
		Identity:            *identity,
		AuthorizationServer: *server,
	}, nil
}
