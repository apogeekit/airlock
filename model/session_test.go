package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"
)

func sessionInputs(t *testing.T) (*AuthorizationTransaction, *TokenResponse) {
	t.Helper()
	auth := &AuthorizationContext{
		Identity: Identity{DID: "did:web:alice.example.com", PDS: "https://pds.example"},
		AuthorizationServer: AuthorizationServerMetadata{
			Issuer:        "https://issuer.example",
			TokenEndpoint: "https://auth.example/token",
		},
	}
	client := &ClientMetadata{
		ClientID:     "https://app.example/oauth/client-metadata.json",
		RedirectURIs: []string{"https://app.example/oauth/callback"},
		Scope:        "atproto transition:generic",
		JWKS:         JWKS{Keys: []JWK{{Kid: "client-key"}}},
	}
	tx, err := NewAuthorizationTransaction(auth, client, client.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.DPoPNonces().Set(auth.AuthorizationServer.TokenEndpoint, "private-nonce"); err != nil {
		t.Fatal(err)
	}
	return tx, &TokenResponse{
		AccessToken: "private-access", RefreshToken: "private-refresh", TokenType: "DPoP",
		ExpiresIn: new(int64(3600)), Scope: "atproto", Subject: auth.Identity.DID,
	}
}

func TestNewSession(t *testing.T) {
	tx, tokens := sessionInputs(t)
	now := tx.ExpiresAt.Add(-time.Minute)
	session, err := NewSession(tx, tokens, now)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(session.AuthorizationContext, tx.AuthorizationContext) ||
		session.ClientID != tx.ClientID || session.ClientSigningKeyID != "client-key" {
		t.Error("session lost the account, server metadata or client binding")
	}
	if session.AccessToken != tokens.AccessToken || session.RefreshToken != tokens.RefreshToken ||
		session.Scope != "atproto" || !session.AccessTokenExpiresAt.Equal(now.Add(time.Hour)) {
		t.Error("session does not reflect the issued tokens, lifetime and granted scope")
	}
	if session.DPoPKey() != tx.DPoPKey() || session.DPoPNonces() != tx.DPoPNonces() {
		t.Error("session did not retain the original DPoP key and nonce store")
	}

	tokens.RefreshToken, tokens.ExpiresIn = "", nil
	session, err = NewSession(tx, tokens, now)
	if err != nil || session == nil || session.RefreshToken != "" || !session.AccessTokenExpiresAt.IsZero() {
		t.Fatalf("expected no refresh token and unknown expiry, got error %v", err)
	}
}

func TestNewSessionRejectsInvalidInputs(t *testing.T) {
	tx, tokens := sessionInputs(t)
	now := tx.ExpiresAt.Add(-time.Minute)
	expired, noKey, noNonces := *tx, *tx, *tx
	expired.ExpiresAt = now
	noKey.dpopKey = nil
	noNonces.dpopNonces = nil
	otherAccount, badLifetime, noToken, bearer := *tokens, *tokens, *tokens, *tokens
	otherAccount.Subject = "did:web:Alice.example.com"
	badLifetime.ExpiresIn = new(int64(9_223_372_037))
	noToken.AccessToken = ""
	bearer.TokenType = "Bearer"
	missingAtproto := *tokens
	missingAtproto.Scope = "transition:generic"
	for _, tt := range []struct {
		name   string
		tx     *AuthorizationTransaction
		tokens *TokenResponse
	}{
		{"nil transaction", nil, tokens},
		{"nil tokens", tx, nil},
		{"expired transaction", &expired, tokens},
		{"missing DPoP key", &noKey, tokens},
		{"missing nonce store", &noNonces, tokens},
		{"different account", tx, &otherAccount},
		{"duration overflow", tx, &badLifetime},
		{"missing access token", tx, &noToken},
		{"wrong token type", tx, &bearer},
		{"missing atproto scope", tx, &missingAtproto},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewSession(tt.tx, tt.tokens, now)
			if got != nil || err == nil || strings.Contains(err.Error(), "private-") {
				t.Fatalf("got session %t, error %v; want only a safe error", got != nil, err)
			}
		})
	}
}

func TestSessionRedactsCredentials(t *testing.T) {
	tx, tokens := sessionInputs(t)
	session, err := NewSession(tx, tokens, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := json.NewEncoder(&output).Encode(session); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&output, "%v %+v %#v", session, *session, session)
	slog.New(slog.NewJSONHandler(&output, nil)).Info("login", "session", session)
	slog.New(slog.NewTextHandler(&output, nil)).Info("login", "session", *session)
	for _, secret := range []string{tokens.AccessToken, tokens.RefreshToken, "private-nonce", tx.State, tx.PKCE.Verifier} {
		if strings.Contains(output.String(), secret) {
			t.Fatal("session exposed credentials in JSON or log output")
		}
	}
}
