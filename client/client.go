package client

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/apogeekit/airlock/httpclient"
	"github.com/apogeekit/airlock/model"
	"github.com/apogeekit/airlock/storage"
)

// ATProtoOAuthClient discovers AT Protocol identities and handles OAuth logins.
type ATProtoOAuthClient interface {
	// StartAuthorization starts a login for handle using scopes declared in
	// the configured metadata. It returns a redirect URL only after saving
	// the transaction for sessionID. The caller manages the session cookie
	// and issues the redirect. Requires WithAuthorization.
	StartAuthorization(ctx context.Context, handle, scope, sessionID string) (string, error)

	// CompleteAuthorization consumes a single-use callback using r.URL.RawQuery
	// and the same browser session ID passed to StartAuthorization. The caller
	// must keep the returned session on the server. Requires WithAuthorization.
	CompleteAuthorization(ctx context.Context, rawQuery, sessionID string) (*model.Session, error)

	// Discover returns the verified identity for a handle and the validated
	// metadata for the authorization server advertised by its PDS.
	Discover(ctx context.Context, handle string) (*model.AuthorizationContext, error)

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
}

type atProtoOAuthClient struct {
	httpClient *httpclient.Client
	resolver   TXTResolver

	metadata         *model.ClientMetadata
	signingKey       *ecdsa.PrivateKey
	transactionStore storage.TransactionStore
}

// ClientOption configures an ATProtoOAuthClient at construction time.
type ClientOption func(*atProtoOAuthClient) error

// WithAuthorization enables StartAuthorization and CompleteAuthorization with
// the app's published metadata, its matching private signing key and a shared
// transaction store. Do not modify the signing key while the client is in use.
func WithAuthorization(
	metadata *model.ClientMetadata,
	signingKey *ecdsa.PrivateKey,
	store storage.TransactionStore,
) ClientOption {
	return func(c *atProtoOAuthClient) error {
		if c.metadata != nil {
			return errors.New("authorization is already configured")
		}
		if metadata == nil {
			return errors.New("authorization requires client metadata")
		}
		// A nil pointer assigned to a TransactionStore makes a non-nil interface.
		value := reflect.ValueOf(store)
		if store == nil || (value.Kind() == reflect.Pointer && value.IsNil()) {
			return errors.New("authorization requires a transaction store")
		}
		if err := metadata.ValidateForAuthorization(signingKey); err != nil {
			return fmt.Errorf("configure authorization: %w", err)
		}

		// Snapshot the redirect URIs and keys used to create transactions.
		snapshot := *metadata
		snapshot.RedirectURIs = slices.Clone(metadata.RedirectURIs)
		snapshot.JWKS.Keys = slices.Clone(metadata.JWKS.Keys)
		c.metadata = &snapshot
		c.signingKey = signingKey
		c.transactionStore = store
		return nil
	}
}

// NewATProtoOAuthClient requires an HTTP client and a DNS TXT resolver. Without
// WithAuthorization, the client supports identity resolution and discovery only.
func NewATProtoOAuthClient(
	httpClient *httpclient.Client,
	resolver TXTResolver,
	options ...ClientOption,
) (ATProtoOAuthClient, error) {
	if httpClient == nil {
		return nil, errors.New("AT Protocol OAuth client requires an HTTP client")
	}
	if resolver == nil {
		return nil, errors.New("AT Protocol OAuth client requires a TXT resolver")
	}
	c := &atProtoOAuthClient{httpClient: httpClient, resolver: resolver}
	for _, option := range options {
		if option == nil {
			return nil, errors.New("AT Protocol OAuth client option must not be nil")
		}
		if err := option(c); err != nil {
			return nil, err
		}
	}
	return c, nil
}
