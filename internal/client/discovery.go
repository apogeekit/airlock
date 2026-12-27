package client

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/apogeekit/airlock/internal/model"
)

func (c *Client) Discover(ctx context.Context, handle string) (*model.AuthorizationContext, error) {
	identity, err := c.ResolveIdentity(ctx, handle)
	if err != nil {
		return nil, fmt.Errorf("discover authorization for %q: %w", handle, err)
	}

	server, err := c.discoverAccountServer(ctx, identity.PDS)
	if err != nil {
		return nil, fmt.Errorf("discover authorization for %q: %w", handle, err)
	}

	return &model.AuthorizationContext{
		Identity:            *identity,
		AuthorizationServer: *server,
	}, nil
}

// An account's PDS must explicitly designate its authorization server, even
// when the two services share an origin.
func (c *Client) discoverAccountServer(ctx context.Context, pds string) (*model.AuthorizationServerMetadata, error) {
	resource, err := c.fetchProtectedResourceMetadata(ctx, pds)
	if err != nil {
		return nil, err
	}
	return c.fetchAuthorizationServerMetadata(ctx, resource.AuthorizationServers[0])
}

// discoverProvider accepts a PDS or an entryway for signup. Only the absence
// of a resource document permits direct discovery at the supplied origin.
func (c *Client) discoverProvider(ctx context.Context, origin string) (*model.AuthorizationServerMetadata, error) {
	origin = strings.TrimSuffix(origin, "/")
	if err := model.ValidateAuthorizationServerOrigin(origin); err != nil {
		return nil, fmt.Errorf("invalid provider origin: %w", err)
	}
	resource, err := c.fetchProtectedResourceMetadata(ctx, origin)
	switch {
	case err == nil:
		origin = resource.AuthorizationServers[0]
	case !errors.Is(err, errMetadataNotFound):
		return nil, err
	}
	server, err := c.fetchAuthorizationServerMetadata(ctx, origin)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(server.PromptValuesSupported, "create") {
		return nil, model.ErrSignupUnsupported
	}
	return server, nil
}
