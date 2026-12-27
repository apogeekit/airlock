package airlock

import (
	"errors"
	"net"

	"github.com/apogeekit/airlock/internal/client"
	"github.com/apogeekit/airlock/internal/httpclient"
	"github.com/apogeekit/airlock/storage"
)

// Client supports sign-in, signup, session management and authenticated XRPC.
// A client returned by New is safe for concurrent use.
type Client struct{ *oauthClient }

// SignInClient supports sign-in, signup and local sessions without XRPC.
type SignInClient struct{ *oauthClient }

type oauthClient struct {
	core     *client.Client
	sessions storage.SessionStore
	metadata []byte
	scope    string
}

// New validates the configuration and creates a client. The session store
// must coordinate refreshes and support atomic PDS nonce updates.
func New(config Config) (*Client, error) {
	if _, ok := config.Stores.Sessions.(SessionStore); !ok {
		return nil, errors.New("airlock: session store must support refresh and atomic PDS nonce updates")
	}
	c, err := newOAuthClient(config, httpclient.NewHttpClient(nil), net.DefaultResolver)
	if err != nil {
		return nil, err
	}
	return &Client{c}, nil
}

// NewSignIn accepts a basic storage.SessionStore for applications that only
// need authentication. Without storage.RefreshableSessionStore, users must sign in
// again when their access token expires.
func NewSignIn(config Config) (*SignInClient, error) {
	c, err := newOAuthClient(config, httpclient.NewHttpClient(nil), net.DefaultResolver)
	if err != nil {
		return nil, err
	}
	return &SignInClient{c}, nil
}
