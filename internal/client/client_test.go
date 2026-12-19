package client

import (
	"context"
	"crypto/ecdsa"
	"net"
	"net/http"
	"testing"

	"github.com/apogeekit/airlock/internal/httpclient"
	"github.com/apogeekit/airlock/internal/model"
	"github.com/apogeekit/airlock/storage"
)

func TestNewRequiresDependencies(t *testing.T) {
	if client, err := New(nil, net.DefaultResolver); client != nil || err == nil {
		t.Errorf("New with no HTTP client = (%v, %v), want a nil client and an error", client, err)
	}
	if client, err := New(httpclient.NewHttpClient(nil), nil); client != nil || err == nil {
		t.Errorf("New with no TXT resolver = (%v, %v), want a nil client and an error", client, err)
	}
}

func testClientCredentials(t *testing.T) (*model.ClientMetadata, *ecdsa.PrivateKey) {
	t.Helper()
	key := testDPoPKey(t)
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := model.NewClientMetadata(publicKey, model.ClientConfig{
		BaseURL: "https://app.example",
		Scope:   "atproto transition:generic",
	})
	if err != nil {
		t.Fatal(err)
	}
	return metadata, key
}

func TestWithAuthorizationRejectsInvalidConfiguration(t *testing.T) {
	metadata, key := testClientCredentials(t)
	store := storage.NewMemoryTransactionStore()
	badID, noRedirect, badRedirect, badScope := *metadata, *metadata, *metadata, *metadata
	badID.ClientID = "not-a-client-id"
	noRedirect.RedirectURIs = nil
	badRedirect.RedirectURIs = []string{"http://app.example/callback"}
	badScope.Scope = "transition:generic"
	valid := WithAuthorization(metadata, key, store)
	for _, tt := range []struct {
		name    string
		options []ClientOption
	}{
		{"nil option", []ClientOption{nil}},
		{"duplicate configuration", []ClientOption{valid, valid}},
		{"missing metadata", []ClientOption{WithAuthorization(nil, key, store)}},
		{"missing signing key", []ClientOption{WithAuthorization(metadata, nil, store)}},
		{"missing store", []ClientOption{WithAuthorization(metadata, key, nil)}},
		{"nil store pointer", []ClientOption{WithAuthorization(metadata, key, (*storage.MemoryTransactionStore)(nil))}},
		{"mismatched signing key", []ClientOption{WithAuthorization(metadata, testDPoPKey(t), store)}},
		{"invalid client ID", []ClientOption{WithAuthorization(&badID, key, store)}},
		{"missing redirect", []ClientOption{WithAuthorization(&noRedirect, key, store)}},
		{"invalid redirect", []ClientOption{WithAuthorization(&badRedirect, key, store)}},
		{"invalid scope", []ClientOption{WithAuthorization(&badScope, key, store)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := New(httpclient.NewHttpClient(nil), net.DefaultResolver, tt.options...)
			if got != nil || err == nil {
				t.Fatalf("got client %t, error %v; want no client and an error", got != nil, err)
			}
		})
	}
}

func TestSessionStoreConfiguration(t *testing.T) {
	metadata, key := testClientCredentials(t)
	auth := WithAuthorization(metadata, key, storage.NewMemoryTransactionStore())
	sessions := WithSessionStore(storage.NewMemorySessionStore())
	for _, tt := range []struct {
		name    string
		options []ClientOption
	}{
		{"missing authorization", []ClientOption{sessions}},
		{"nil store", []ClientOption{auth, WithSessionStore(nil)}},
		{"nil store pointer", []ClientOption{auth, WithSessionStore((*storage.MemorySessionStore)(nil))}},
		{"duplicate store", []ClientOption{auth, sessions, sessions}},
		{"negative refresh buffer", []ClientOption{auth, sessions, WithRefreshBuffer(-1)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := New(httpclient.NewHttpClient(nil), net.DefaultResolver, tt.options...)
			if err == nil || got != nil {
				t.Error("accepted invalid session configuration")
			}
		})
	}
}

func newHTTPOnlyTestClient(t *testing.T, transport http.RoundTripper) *Client {
	t.Helper()
	resolver := txtResolverFunc(func(context.Context, string) ([]string, error) {
		t.Fatal("unexpected TXT lookup")
		return nil, nil
	})
	return &Client{httpClient: httpclient.NewHttpClient(transport), resolver: resolver}
}
