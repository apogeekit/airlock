package client

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"time"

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

	// GetSession returns a session after persisting any required refresh.
	GetSession(ctx context.Context, sessionID string) (*model.Session, error)

	// DeleteSession logs out this session locally, without revoking other logins.
	DeleteSession(ctx context.Context, sessionID string) error

	// Query performs an authenticated XRPC GET on the session's PDS.
	Query(ctx context.Context, sessionID, nsid string, params url.Values) (json.RawMessage, error)

	// Procedure performs an authenticated XRPC POST on the session's PDS.
	// Pass nil for no input. Transport failures never trigger a replay.
	Procedure(ctx context.Context, sessionID, nsid string, body json.RawMessage) (json.RawMessage, error)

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
	signingKeyID     string
	transactionStore storage.TransactionStore
	sessionStore     storage.SessionStore
	refreshBuffer    time.Duration
}

// ClientOption configures an ATProtoOAuthClient at construction time.
type ClientOption func(*atProtoOAuthClient) error

func nilStore(store any) bool {
	value := reflect.ValueOf(store)
	return store == nil || (value.Kind() == reflect.Pointer && value.IsNil())
}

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
		if nilStore(store) {
			return errors.New("authorization requires a transaction store")
		}
		if err := metadata.ValidateForAuthorization(signingKey); err != nil {
			return fmt.Errorf("configure authorization: %w", err)
		}
		kid, err := model.ClientSigningKeyID(signingKey)
		if err != nil {
			return fmt.Errorf("configure authorization: %w", err)
		}

		// Snapshot the redirect URIs and keys used to create transactions.
		snapshot := *metadata
		snapshot.RedirectURIs = slices.Clone(metadata.RedirectURIs)
		snapshot.JWKS.Keys = slices.Clone(metadata.JWKS.Keys)
		c.metadata = &snapshot
		c.signingKey = signingKey
		c.signingKeyID = kid
		c.transactionStore = store
		return nil
	}
}

// WithSessionStore enables GetSession and DeleteSession with WithAuthorization.
// Automatic rotation requires a storage.RefreshableSessionStore.
// Query and Procedure require a storage.PDSNonceStore.
func WithSessionStore(store storage.SessionStore) ClientOption {
	return func(c *atProtoOAuthClient) error {
		if nilStore(store) {
			return errors.New("session store is required")
		}
		if c.sessionStore != nil {
			return errors.New("session store is already configured")
		}
		c.sessionStore = store
		return nil
	}
}

// WithRefreshBuffer sets the lead time for refresh. Zero disables early refresh.
func WithRefreshBuffer(buffer time.Duration) ClientOption {
	return func(c *atProtoOAuthClient) error {
		if buffer < 0 {
			return errors.New("refresh buffer cannot be negative")
		}
		c.refreshBuffer = buffer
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
	c := &atProtoOAuthClient{httpClient: httpClient, resolver: resolver, refreshBuffer: model.DefaultRefreshBuffer}
	for _, option := range options {
		if option == nil {
			return nil, errors.New("AT Protocol OAuth client option must not be nil")
		}
		if err := option(c); err != nil {
			return nil, err
		}
	}
	if c.sessionStore != nil && c.metadata == nil {
		return nil, errors.New("WithSessionStore requires WithAuthorization")
	}
	return c, nil
}
