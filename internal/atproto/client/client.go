package client

import (
	"context"
	"errors"

	"github.com/solimaniac/trmnl-atproto/internal/atproto/model"
	httpclient "github.com/solimaniac/trmnl-atproto/internal/client"
)

// ATProtoOAuthClient resolves AT Protocol identities and discovers OAuth metadata.
type ATProtoOAuthClient interface {
	// ResolveIdentity resolves a handle, verifies the DID document claims it,
	// and returns the identity with its PDS origin.
	ResolveIdentity(ctx context.Context, handle string) (*model.Identity, error)

	// ResolveHandle queries DNS first, then checks the handle's HTTPS endpoint.
	// A valid DNS DID is sufficient if the HTTPS transport fails.
	ResolveHandle(ctx context.Context, handle string) (string, error)

	// ResolveHandleDNS returns the unique valid DID from the handle's _atproto TXT records.
	ResolveHandleDNS(ctx context.Context, handle string) (string, error)

	// ResolveHandleHTTPS fetches the DID from the handle's well-known HTTPS
	// endpoint without querying DNS TXT records.
	ResolveHandleHTTPS(ctx context.Context, handle string) (string, error)

	// ResolveDID fetches a DID document over HTTPS and requires its ID to match did exactly.
	ResolveDID(ctx context.Context, did string) (*model.DIDDocument, error)

	// FetchProtectedResourceMetadata fetches OAuth metadata for a PDS origin.
	FetchProtectedResourceMetadata(ctx context.Context, pdsURL string) (*model.ProtectedResourceMetadata, error)

	// FetchAuthorizationServerMetadata accepts an issuer origin with an optional
	// root slash and requires the returned issuer to match the origin exactly.
	FetchAuthorizationServerMetadata(ctx context.Context, issuer string) (*model.AuthorizationServerMetadata, error)
}

type atProtoOAuthClient struct {
	httpClient *httpclient.Client
	resolver   TXTResolver
}

// NewATProtoOAuthClient requires an HTTP client and a DNS TXT resolver.
func NewATProtoOAuthClient(httpClient *httpclient.Client, resolver TXTResolver) (ATProtoOAuthClient, error) {
	if httpClient == nil {
		return nil, errors.New("AT Protocol OAuth client requires an HTTP client")
	}
	if resolver == nil {
		return nil, errors.New("AT Protocol OAuth client requires a TXT resolver")
	}
	return &atProtoOAuthClient{httpClient: httpClient, resolver: resolver}, nil
}
