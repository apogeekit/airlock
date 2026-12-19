package client

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/apogeekit/airlock/internal/model"
)

func testRefreshSession(t *testing.T, signingKey *ecdsa.PrivateKey) *model.Session {
	t.Helper()
	tx := testTokenTransaction(t)
	now := time.Now().Add(-time.Minute)
	if _, err := tx.SignClientAssertion(signingKey, now); err != nil {
		t.Fatal(err)
	}
	if err := tx.DPoPNonces().Set(tokenEndpoint, "from-login"); err != nil {
		t.Fatal(err)
	}
	session, err := model.NewSession(tx, &model.TokenResponse{
		AccessToken: "sensitive-old-access", RefreshToken: "sensitive+old%2B&refresh=1",
		TokenType: "DPoP", ExpiresIn: new(int64(60)), Scope: tx.Scope, Subject: tx.AuthorizationContext.Identity.DID,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	return session
}

func TestRefreshSessionNonceRetry(t *testing.T) {
	metadata, key := testClientCredentials(t)
	session := testRefreshSession(t, key)
	original := *session
	wantForm := url.Values{
		"grant_type":            {"refresh_token"},
		"refresh_token":         {session.RefreshToken},
		"client_id":             {session.ClientID},
		"client_assertion_type": {jwtBearerAssertionType},
	}
	issuer := session.AuthorizationContext.AuthorizationServer.Issuer
	grant := tokenNonceChallenge(t, wantForm, issuer, "from-login", key, session.DPoPKey())
	client := newHTTPOnlyTestClient(t, grant)
	client.metadata, client.signingKey = metadata, key
	start := time.Now()
	got, err := client.refreshSession(t.Context(), session)
	if err != nil || got == nil {
		t.Fatalf("expected a refreshed session: %v", err)
	}
	if got == session || !reflect.DeepEqual(*session, original) {
		t.Error("refresh replaced credentials on the input session")
	}
	if !reflect.DeepEqual(got.AuthorizationContext, original.AuthorizationContext) ||
		got.ClientID != original.ClientID || got.ClientSigningKeyID != original.ClientSigningKeyID ||
		got.DPoPKey() != original.DPoPKey() || got.DPoPNonces() != original.DPoPNonces() {
		t.Error("refresh changed the session binding")
	}
	if got.AccessToken != "sensitive-access" || got.RefreshToken != "sensitive-refresh" ||
		got.Scope != "atproto" || got.AccessTokenLifetime != time.Hour ||
		got.AccessTokenExpiresAt.Before(start.Add(time.Hour)) || got.AccessTokenExpiresAt.After(time.Now().Add(time.Hour)) {
		t.Error("refresh did not apply the new tokens, lifetime and granted scope")
	}
	if nonce, err := got.DPoPNonces().Get(tokenEndpoint); err != nil || nonce != "latest" {
		t.Error("lost the token endpoint nonce")
	}
}

func TestRefreshSessionWithoutRotationOrLifetime(t *testing.T) {
	const body = `{"access_token":"new","token_type":"DPoP","scope":"atproto","sub":"did:web:alice.example.com"}`
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		req.Body.Close()
		return dpopResponse(http.StatusOK, "next", io.NopCloser(strings.NewReader(body))), nil
	}))
	client.signingKey = testDPoPKey(t)
	session := testRefreshSession(t, client.signingKey)
	got, err := client.refreshSession(t.Context(), session)
	if err != nil || got == nil || got.AccessToken != "new" || got.RefreshToken != session.RefreshToken ||
		!got.AccessTokenExpiresAt.IsZero() || got.AccessTokenLifetime != 0 || got.NeedsRefresh(time.Now(), model.DefaultRefreshBuffer) {
		t.Fatalf("expected the unrotated refresh token and an unknown new lifetime: %v", err)
	}
}

func TestRefreshSessionRejectsInvalidInput(t *testing.T) {
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("sent credentials for an invalid session")
		return nil, nil
	}))
	client.metadata, client.signingKey = testClientCredentials(t)
	session := testRefreshSession(t, client.signingKey)
	noToken, noDID, noKeyID, wrongClient, badEndpoint := *session, *session, *session, *session, *session
	noToken.RefreshToken = ""
	noDID.AuthorizationContext.Identity.DID = ""
	noKeyID.ClientSigningKeyID = ""
	wrongClient.ClientID = "https://other.example/client.json"
	badEndpoint.AuthorizationContext.AuthorizationServer.TokenEndpoint = "http://auth.example/token"
	for _, tt := range []struct {
		name    string
		session *model.Session
		key     *ecdsa.PrivateKey
	}{
		{"nil session", nil, client.signingKey},
		{"missing refresh token", &noToken, client.signingKey},
		{"missing DID", &noDID, client.signingKey},
		{"missing key ID", &noKeyID, client.signingKey},
		{"different client", &wrongClient, client.signingKey},
		{"insecure endpoint", &badEndpoint, client.signingKey},
		{"missing signing key", session, nil},
		{"rotated signing key", session, testDPoPKey(t)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := *client
			c.signingKey = tt.key
			if got, err := c.refreshSession(t.Context(), tt.session); got != nil || err == nil || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("expected a safe error and no session")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := client.refreshSession(ctx, session); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled refresh: got session %t, error %v", got != nil, err)
	}
}

func TestRefreshSessionDoesNotReplayFailures(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		body   string
	}{
		{"transport failure", 0, ""},
		{"invalid grant", 400, `{"error":"invalid_grant","error_description":"sensitive"}`},
		{"server failure", 503, tokenResponseJSON},
		{"different DID", 200, strings.Replace(tokenResponseJSON, "alice", "Alice", 1)},
		{"wrong token type", 200, strings.Replace(tokenResponseJSON, "DPoP", "Bearer", 1)},
		{"malformed response", 200, tokenResponseJSON + `{}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var attempts int
			body := &trackedMetadataBody{Reader: strings.NewReader(tt.body)}
			client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
				attempts++
				req.Body.Close()
				if tt.status == 0 {
					return nil, io.ErrUnexpectedEOF
				}
				return dpopResponse(tt.status, "nonce", body), nil
			}))
			client.signingKey = testDPoPKey(t)
			session := testRefreshSession(t, client.signingKey)
			original := *session
			got, err := client.refreshSession(t.Context(), session)
			if got != nil || err == nil || strings.Contains(err.Error(), "sensitive") || !reflect.DeepEqual(*session, original) {
				t.Fatal("expected a safe error without replacing credentials")
			}
			if attempts != 1 {
				t.Errorf("attempts = %d, want one", attempts)
			}
			if tt.status == 0 && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("lost transport error: %v", err)
			}
			if tt.status != 0 && !body.closed {
				t.Error("refresh response body was not closed")
			}
		})
	}
}
