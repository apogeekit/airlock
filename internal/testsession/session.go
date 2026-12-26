// Package testsession shares synthetic session construction between storage's
// own tests and airlocktest without introducing an import cycle.
package testsession

import (
	"testing"
	"time"

	"github.com/apogeekit/airlock/internal/model"
)

// New builds an independent login with dummy credentials and a fresh DPoP key.
func New(t testing.TB) *model.Session {
	t.Helper()
	handle, err := model.NewHandle("alice.example.com")
	if err != nil {
		t.Fatal(err)
	}
	auth := &model.AuthorizationContext{
		Identity: model.Identity{Handle: handle, DID: "did:web:alice.example.com", PDS: "https://pds.example"},
		AuthorizationServer: model.AuthorizationServerMetadata{
			Issuer:                        "https://auth.example",
			TokenEndpoint:                 "https://auth.example/token",
			ScopesSupported:               []string{"atproto"},
			RequireRequestURIRegistration: new(true),
		},
	}
	client := &model.ClientMetadata{
		ClientID:     "https://app.example/oauth/client-metadata.json",
		RedirectURIs: []string{"https://app.example/oauth/callback"},
		Scope:        "atproto",
		JWKS:         model.JWKS{Keys: []model.JWK{{Kid: "client-key"}}},
	}
	tx, err := model.NewAuthorizationTransaction(auth, client, client.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.DPoPNonces().Set(auth.AuthorizationServer.TokenEndpoint, "token-nonce"); err != nil {
		t.Fatal(err)
	}
	session, err := model.NewSession(tx, &model.TokenResponse{
		AccessToken: "private-access", RefreshToken: "private-refresh", TokenType: "DPoP",
		ExpiresIn: new(int64(3600)), Scope: "atproto", Subject: auth.Identity.DID,
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return session
}
