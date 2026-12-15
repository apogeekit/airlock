package model

import (
	"bytes"
	"crypto/elliptic"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNewAuthorizationTransaction(t *testing.T) {
	handle, err := NewHandle("alice.example")
	if err != nil {
		t.Fatal(err)
	}
	authorization := &AuthorizationContext{
		Identity: Identity{
			Handle: handle,
			DID:    "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
			PDS:    "https://pds.example",
		},
		AuthorizationServer: AuthorizationServerMetadata{
			Issuer:                        "https://auth.example",
			AuthorizationEndpoint:         "https://auth.example/authorize",
			TokenEndpoint:                 "https://auth.example/token",
			CodeChallengeMethodsSupported: []string{"S256"},
		},
	}
	client := &ClientMetadata{
		ClientID:     "https://app.example/oauth/client-metadata.json",
		RedirectURIs: []string{"https://app.example/oauth/callback", "https://app.example/other/callback"},
		Scope:        "atproto transition:generic transition:email",
	}
	const scope = "atproto transition:email"

	start := time.Now()
	got, err := NewAuthorizationTransaction(authorization, client, scope)
	end := time.Now()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.AuthorizationContext, *authorization) {
		t.Errorf("authorization context = %+v, want %+v", got.AuthorizationContext, *authorization)
	}
	if got.ClientID != client.ClientID || got.RedirectURI != client.RedirectURIs[0] || got.Scope != scope {
		t.Errorf("client ID, redirect URI, and scope = (%q, %q, %q), want (%q, %q, %q)",
			got.ClientID, got.RedirectURI, got.Scope, client.ClientID, client.RedirectURIs[0], scope)
	}
	const lifetime = 10 * time.Minute
	if got.ExpiresAt.Before(start.Add(lifetime)) || got.ExpiresAt.After(end.Add(lifetime)) {
		t.Errorf("expiry = %v, want between %v and %v", got.ExpiresAt, start.Add(lifetime), end.Add(lifetime))
	}

	assertRandomOAuthValue(t, got.State)
	assertRandomOAuthValue(t, got.PKCE.Verifier)
	if got.State == got.PKCE.Verifier {
		t.Error("state and PKCE verifier must be generated independently")
	}
	if got.PKCE.Challenge != generateCodeChallenge(got.PKCE.Verifier) {
		t.Error("PKCE challenge does not match the verifier")
	}

	next, err := NewAuthorizationTransaction(authorization, client, scope)
	if err != nil {
		t.Fatal(err)
	}
	if next.State == got.State || next.PKCE.Verifier == got.PKCE.Verifier || next.PKCE.Challenge == got.PKCE.Challenge {
		t.Error("a new transaction reused state or PKCE values")
	}

	firstKey, nextKey := got.DPoPKey(), next.DPoPKey()
	if firstKey == nil || nextKey == nil {
		t.Fatal("each transaction must have a DPoP key")
	}
	if firstKey.Curve != elliptic.P256() || nextKey.Curve != elliptic.P256() {
		t.Fatal("transaction DPoP keys must use P-256")
	}
	if firstKey.Equal(nextKey) {
		t.Error("a new transaction reused the DPoP key")
	}
	if retained := got.DPoPKey(); retained == nil || !retained.Equal(firstKey) {
		t.Error("the transaction did not retain its DPoP key")
	}

	if got.DPoPNonces() == nil || next.DPoPNonces() == nil {
		t.Fatal("each transaction must have a DPoP nonce store")
	}
	target := authorization.AuthorizationServer.TokenEndpoint
	if err := got.DPoPNonces().Set(target, "first"); err != nil {
		t.Fatal(err)
	}
	if nonce, err := got.DPoPNonces().Get(target); err != nil || nonce != "first" {
		t.Errorf("first transaction nonce = (%q, %v), want retained nonce", nonce, err)
	}
	if nonce, err := next.DPoPNonces().Get(target); err != nil || nonce != "" {
		t.Errorf("new transaction nonce = (%q, %v), want empty nonce", nonce, err)
	}
}

func TestAuthorizationTransactionJSONOmitsDPoPState(t *testing.T) {
	key, err := GenerateDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	var nonces DPoPNonceStore
	if err := nonces.Set("https://auth.example/token", "private-nonce"); err != nil {
		t.Fatal(err)
	}
	withDPoP, err := json.Marshal(&AuthorizationTransaction{dpopKey: key, dpopNonces: &nonces})
	if err != nil {
		t.Fatal(err)
	}
	withoutDPoP, err := json.Marshal(&AuthorizationTransaction{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(withDPoP, withoutDPoP) {
		t.Error("DPoP state changed the transaction's JSON representation")
	}
}

func TestAuthorizationTransactionSigningKeyRotation(t *testing.T) {
	old, err := getSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	current, err := getSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	oldJWK, err := signingKeyJWK(old)
	if err != nil {
		t.Fatal(err)
	}
	currentJWK, err := signingKeyJWK(current)
	if err != nil {
		t.Fatal(err)
	}
	authorization := &AuthorizationContext{
		AuthorizationServer: AuthorizationServerMetadata{Issuer: "https://auth.example"},
	}
	client := &ClientMetadata{
		ClientID:     "https://app.example/oauth/client-metadata.json",
		RedirectURIs: []string{"https://app.example/oauth/callback"},
		Scope:        "atproto",
		JWKS:         JWKS{Keys: []JWK{*oldJWK, *currentJWK}},
	}
	transaction, err := NewAuthorizationTransaction(authorization, client, client.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if transaction.ClientSigningKeyID != "" {
		t.Fatal("selected a signing key based on JWKS order")
	}
	assertion, err := transaction.SignClientAssertion(current, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	header, _ := verifyES256JWT(t, assertion, &current.PublicKey)
	if transaction.ClientSigningKeyID != currentJWK.Kid || header["kid"] != transaction.ClientSigningKeyID {
		t.Fatal("transaction did not retain the signing key ID from the assertion")
	}
	if assertion, err := transaction.SignClientAssertion(old, time.Now()); err == nil || assertion != "" {
		t.Error("signed an assertion with a different client key")
	}
	if transaction.ClientSigningKeyID != currentJWK.Kid {
		t.Error("changed the transaction's signing key ID")
	}
}

func TestNewAuthorizationTransactionRejectsInvalidInputs(t *testing.T) {
	authorization := &AuthorizationContext{}
	client := &ClientMetadata{
		ClientID:     "https://app.example/oauth/client-metadata.json",
		RedirectURIs: []string{"https://app.example/oauth/callback"},
		Scope:        "atproto transition:generic",
	}
	missingID, missingRedirect, emptyRedirect := *client, *client, *client
	missingID.ClientID = ""
	missingRedirect.RedirectURIs = nil
	emptyRedirect.RedirectURIs = []string{""}

	for _, tt := range []struct {
		name          string
		authorization *AuthorizationContext
		client        *ClientMetadata
		scope         string
		wantErr       string
	}{
		{"missing authorization", nil, client, "atproto", "authorization context is required"},
		{"missing client", authorization, nil, "atproto", "client metadata with a client ID is required"},
		{"missing client ID", authorization, &missingID, "atproto", "client ID is required"},
		{"missing redirect URI", authorization, &missingRedirect, "atproto", "must specify a redirect URI"},
		{"empty redirect URI", authorization, &emptyRedirect, "atproto", "must specify a redirect URI"},
		{"missing atproto", authorization, client, "transition:generic", `must include "atproto"`},
		{"undeclared scope", authorization, client, "atproto transition", `requested scope "transition" is not declared`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewAuthorizationTransaction(tt.authorization, tt.client, tt.scope)
			if got != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("constructor returned a transaction: %t, error: %v; want no transaction and error containing %q",
					got != nil, err, tt.wantErr)
			}
		})
	}
}

func TestAuthorizationTransactionIsExpired(t *testing.T) {
	deadline := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	transaction := AuthorizationTransaction{ExpiresAt: deadline}
	for _, tt := range []struct {
		name string
		now  time.Time
		want bool
	}{
		{"before", deadline.Add(-time.Nanosecond), false},
		{"at", deadline, true},
		{"after", deadline.Add(time.Nanosecond), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := transaction.IsExpired(tt.now); got != tt.want {
				t.Errorf("IsExpired(%v) = %t, want %t", tt.now, got, tt.want)
			}
		})
	}
}
