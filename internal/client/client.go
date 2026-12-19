package client

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/apogeekit/airlock/internal/httpclient"
	"github.com/apogeekit/airlock/internal/model"
	"github.com/apogeekit/airlock/storage"
)

// Client implements the internal protocol operations.
type Client struct {
	httpClient       *httpclient.Client
	resolver         TXTResolver
	allowTestHandles bool

	metadata         *model.ClientMetadata
	signingKey       *ecdsa.PrivateKey
	signingKeyID     string
	transactionStore storage.TransactionStore
	sessionStore     storage.SessionStore
	refreshBuffer    time.Duration
}

// ClientOption configures a Client at construction time.
type ClientOption func(*Client) error

func nilStore(store any) bool {
	value := reflect.ValueOf(store)
	switch value.Kind() {
	case reflect.Invalid:
		return true
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	}
	return false
}

// WithAuthorization enables StartAuthorization and CompleteAuthorization with
// the app's published metadata, its matching private signing key and a shared
// transaction store. Do not modify the signing key while the client is in use.
func WithAuthorization(
	metadata *model.ClientMetadata,
	signingKey *ecdsa.PrivateKey,
	store storage.TransactionStore,
) ClientOption {
	return func(c *Client) error {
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
	return func(c *Client) error {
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

// WithTestHandles permits .test handles and did:web names on this client only.
func WithTestHandles() ClientOption {
	return func(c *Client) error {
		c.allowTestHandles = true
		return nil
	}
}

// WithRefreshBuffer sets the lead time for refresh. Zero disables early refresh.
func WithRefreshBuffer(buffer time.Duration) ClientOption {
	return func(c *Client) error {
		if buffer < 0 {
			return errors.New("refresh buffer cannot be negative")
		}
		c.refreshBuffer = buffer
		return nil
	}
}

// New requires an HTTP client and a DNS TXT resolver. Without
// WithAuthorization, the client supports identity resolution and discovery only.
func New(
	httpClient *httpclient.Client,
	resolver TXTResolver,
	options ...ClientOption,
) (*Client, error) {
	if httpClient == nil {
		return nil, errors.New("AT Protocol OAuth client requires an HTTP client")
	}
	if resolver == nil {
		return nil, errors.New("AT Protocol OAuth client requires a TXT resolver")
	}
	c := &Client{httpClient: httpClient, resolver: resolver, refreshBuffer: model.DefaultRefreshBuffer}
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

// Resolver shares a connection pool for standalone identity and discovery calls.
var Resolver = sync.OnceValue(func() *Client {
	return &Client{httpClient: httpclient.NewHttpClient(nil), resolver: net.DefaultResolver}
})
