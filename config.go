package airlock

import (
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"time"

	"github.com/apogeekit/airlock/internal/client"
	"github.com/apogeekit/airlock/internal/httpclient"
	"github.com/apogeekit/airlock/internal/model"
	"github.com/apogeekit/airlock/storage"
)

// Config describes a confidential web client. New takes a snapshot of the
// settings and signing key. Stores must remain available for the client's life.
type Config struct {
	// BaseURL is the public HTTPS URL prefix without a port, query or fragment.
	BaseURL string
	// ClientName is an optional display name for the application.
	ClientName string
	// SigningKey is the application's persistent P-256 key.
	SigningKey *ecdsa.PrivateKey `json:"-"`
	// Scope is the space-separated set of scopes to declare and request.
	// It defaults to "atproto" and must always include "atproto".
	Scope string
	// Stores supplies both required persistence backends.
	Stores Stores `json:"-"`
	// RefreshBuffer defaults to 30 seconds. A pointer to zero disables early
	// refresh. Airlock caps the buffer at half the access token's lifetime.
	RefreshBuffer *time.Duration
	// AllowTestHandles admits .test handles and did:web names for development.
	// HTTPS and public destination checks still apply.
	AllowTestHandles bool
}

// SessionStore is the set of capabilities required by New.
type SessionStore interface {
	storage.RefreshableSessionStore
	storage.PDSNonceStore
}

// Stores supplies the pending login and authenticated session backends.
// NewSignIn accepts a basic session store. New requires a SessionStore.
type Stores struct {
	Transactions storage.TransactionStore
	Sessions     storage.SessionStore
}

// MemoryStores allocates a fresh pair of process-local stores. All pending
// logins and authenticated sessions disappear when the process exits.
func MemoryStores() Stores {
	return Stores{
		Transactions: storage.NewMemoryTransactionStore(),
		Sessions:     storage.NewMemorySessionStore(),
	}
}

func newOAuthClient(config Config, network *httpclient.Client, resolver client.TXTResolver) (*oauthClient, error) {
	key, err := model.CloneSigningKey(config.SigningKey)
	if err != nil {
		return nil, fmt.Errorf("airlock: signing key: %w", err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("airlock: public key: %w", err)
	}
	if config.Scope == "" {
		config.Scope = "atproto"
	}
	metadata, err := model.NewClientMetadata(publicKey, model.ClientConfig{
		BaseURL: config.BaseURL, ClientName: config.ClientName, Scope: config.Scope,
	})
	if err != nil {
		return nil, fmt.Errorf("airlock: %w", err)
	}
	options := []client.ClientOption{
		client.WithAuthorization(metadata, key, config.Stores.Transactions),
		client.WithSessionStore(config.Stores.Sessions),
	}
	if config.AllowTestHandles {
		options = append(options, client.WithTestHandles())
	}
	if config.RefreshBuffer != nil {
		options = append(options, client.WithRefreshBuffer(*config.RefreshBuffer))
	}
	core, err := client.New(network, resolver, options...)
	if err != nil {
		return nil, fmt.Errorf("airlock: %w", err)
	}
	document, err := json.Marshal(metadata)
	if err != nil {
		return nil, fmt.Errorf("airlock: encode metadata: %w", err)
	}
	return &oauthClient{core: core, sessions: config.Stores.Sessions, metadata: document, scope: metadata.Scope}, nil
}
