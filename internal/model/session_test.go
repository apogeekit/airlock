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
		Identity: Identity{Handle: Handle{name: "alice.example.com"}, DID: "did:web:alice.example.com", PDS: "https://pds.example"},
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
		session.Scope != "atproto" || session.AccessTokenLifetime != time.Hour ||
		!session.AccessTokenExpiresAt.Equal(now.Add(time.Hour)) {
		t.Error("session does not reflect the issued tokens, lifetime and granted scope")
	}
	if session.DPoPKey() != tx.DPoPKey() || session.DPoPNonces() != tx.DPoPNonces() {
		t.Error("session did not retain the original DPoP key and nonce store")
	}

	tokens.RefreshToken, tokens.ExpiresIn = "", nil
	session, err = NewSession(tx, tokens, now)
	if err != nil || session == nil || session.CanRefresh() ||
		!session.AccessTokenExpiresAt.IsZero() || session.AccessTokenLifetime != 0 {
		t.Fatalf("expected no refresh token and unknown expiry, got error %v", err)
	}
}

func TestSessionRefreshTiming(t *testing.T) {
	deadline := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	session := &Session{AccessTokenExpiresAt: deadline, RefreshToken: "private-refresh"}
	for _, tt := range []struct {
		name      string
		remaining time.Duration
		buffer    time.Duration
		expired   bool
		refresh   bool
	}{
		{"before window", 30*time.Second + time.Nanosecond, DefaultRefreshBuffer, false, false},
		{"start of window", 30 * time.Second, DefaultRefreshBuffer, false, true},
		{"in window", 2 * time.Second, DefaultRefreshBuffer, false, true},
		{"custom buffer", 2 * time.Second, time.Second, false, false},
		{"disabled", time.Nanosecond, 0, false, false},
		{"deadline", 0, 0, true, true},
		{"negative buffer cannot delay expiry", 0, -time.Second, true, true},
		{"past deadline", -time.Nanosecond, DefaultRefreshBuffer, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			now := deadline.Add(-tt.remaining)
			if got := session.IsAccessTokenExpired(now); got != tt.expired {
				t.Errorf("IsAccessTokenExpired = %t, want %t", got, tt.expired)
			}
			if got := session.NeedsRefresh(now, tt.buffer); got != tt.refresh {
				t.Errorf("NeedsRefresh = %t, want %t", got, tt.refresh)
			}
		})
	}
}

func TestSessionUnknownExpiration(t *testing.T) {
	session := &Session{RefreshToken: "private-refresh"}
	if !session.CanRefresh() {
		t.Fatal("an unknown deadline should not prevent refresh after a server rejection")
	}
	start := time.Now()
	for _, now := range []time.Time{time.Time{}, start, start.Add(24 * time.Hour)} {
		if session.IsAccessTokenExpired(now) || session.NeedsRefresh(now, DefaultRefreshBuffer) {
			t.Error("an unknown deadline triggered expiration or proactive refresh")
		}
	}
}

func TestSessionWithoutRefreshToken(t *testing.T) {
	deadline := time.Now()
	session := &Session{AccessTokenExpiresAt: deadline}
	if session.CanRefresh() || session.NeedsRefresh(deadline.Add(-time.Nanosecond), DefaultRefreshBuffer) {
		t.Error("a valid token without a refresh token should remain usable up to the deadline")
	}
	if !session.IsAccessTokenExpired(deadline) || !session.NeedsRefresh(deadline, DefaultRefreshBuffer) {
		t.Error("an expired token without a refresh token requires a new login")
	}
}

func TestSessionShortAccessTokenLifetime(t *testing.T) {
	tx, tokens := sessionInputs(t)
	tokens.ExpiresIn = new(int64(1))
	now := time.Now()
	session, err := NewSession(tx, tokens, now)
	if err != nil {
		t.Fatal(err)
	}
	midpoint := now.Add(500 * time.Millisecond)
	if session.NeedsRefresh(now, DefaultRefreshBuffer) ||
		session.NeedsRefresh(midpoint.Add(-time.Nanosecond), DefaultRefreshBuffer) ||
		!session.NeedsRefresh(midpoint, DefaultRefreshBuffer) {
		t.Error("a one-second token should enter the default refresh window at 500ms")
	}
	if session.NeedsRefresh(midpoint, 100*time.Millisecond) {
		t.Error("the lifetime cap should not increase a smaller configured buffer")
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
	invalidToken := *tokens
	invalidToken.AccessToken = "private-access:invalid"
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
		{"invalid access token", tx, &invalidToken},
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
