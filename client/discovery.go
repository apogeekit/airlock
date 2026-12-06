package client

import (
	"context"
	"fmt"

	"github.com/apogeekit/airlock/model"
)

func (c *atProtoOAuthClient) Discover(ctx context.Context, handle string) (*model.AuthorizationContext, error) {
	identity, err := c.resolveIdentity(ctx, handle)
	if err != nil {
		return nil, fmt.Errorf("discover authorization for %q: %w", handle, err)
	}

	resource, err := c.FetchProtectedResourceMetadata(ctx, identity.PDS)
	if err != nil {
		return nil, fmt.Errorf("discover authorization for %q: %w", handle, err)
	}

	// FetchProtectedResourceMetadata validates that exactly one issuer is advertised.
	server, err := c.fetchAuthorizationServerMetadata(ctx, resource.AuthorizationServers[0])
	if err != nil {
		return nil, fmt.Errorf("discover authorization for %q: %w", handle, err)
	}

	return &model.AuthorizationContext{
		Identity:            *identity,
		AuthorizationServer: *server,
	}, nil
}
