// Package discovery locates an AT Protocol account's verified PDS and
// authorization server without starting an OAuth login.
package discovery

import (
	"context"

	"github.com/apogeekit/airlock/identity"
	"github.com/apogeekit/airlock/internal/client"
	"github.com/apogeekit/airlock/internal/model"
)

// Result pairs a verified identity with its PDS's OAuth server metadata.
type Result struct {
	Identity            identity.Identity
	AuthorizationServer AuthorizationServerMetadata
}

// AuthorizationServerMetadata contains the issuer, endpoints and supported
// OAuth capabilities returned by the authorization server.
type AuthorizationServerMetadata = model.AuthorizationServerMetadata

// Discover verifies the handle, DID document, protected resource metadata
// and authorization server metadata. It requires no application signing key.
func Discover(ctx context.Context, handle string) (*Result, error) {
	auth, err := client.Resolver().Discover(ctx, handle)
	if err != nil {
		return nil, err
	}
	id := auth.Identity
	return &Result{
		Identity:            identity.Identity{DID: id.DID, Handle: id.Handle.String(), PDS: id.PDS},
		AuthorizationServer: auth.AuthorizationServer,
	}, nil
}
