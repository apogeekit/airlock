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
	"testing/synctest"
	"time"

	"github.com/apogeekit/airlock/internal/model"
)

const parResponseJSON = `{"request_uri":"urn:ietf:params:oauth:request_uri:abc123","expires_in":90}`

func testPARTransaction(t *testing.T) *model.AuthorizationTransaction {
	t.Helper()
	authorization := &model.AuthorizationContext{
		AuthorizationServer: model.AuthorizationServerMetadata{
			Issuer:                             "https://issuer.example",
			PushedAuthorizationRequestEndpoint: dpopEndpoint,
		},
	}
	client := &model.ClientMetadata{
		ClientID:     "https://app.example/oauth/client-metadata.json",
		RedirectURIs: []string{"https://app.example/oauth/callback?next=a%2Bb&tab=home"},
		Scope:        "atproto transition:generic",
	}
	transaction, err := model.NewAuthorizationTransaction(authorization, client, client.Scope)
	if err != nil {
		t.Fatal(err)
	}
	return transaction
}

func TestBuildPARRequestFactoryOmitsEmptyLoginHint(t *testing.T) {
	build := buildPARRequestFactory(testPARTransaction(t), testDPoPKey(t), "")
	req, err := build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer req.Body.Close()
	if err := req.ParseForm(); err != nil {
		t.Fatal(err)
	}
	if req.PostForm.Has("login_hint") {
		t.Error("expected login_hint to be omitted when no handle is supplied")
	}
}

func TestPushAuthorizationRequestNonceRetry(t *testing.T) {
	transaction := testPARTransaction(t)
	signingKey := testDPoPKey(t)
	const loginHint = "alice.example"
	wantForm := url.Values{
		"client_id":             {transaction.ClientID},
		"redirect_uri":          {transaction.RedirectURI},
		"scope":                 {transaction.Scope},
		"state":                 {transaction.State},
		"response_type":         {"code"},
		"code_challenge":        {transaction.PKCE.Challenge},
		"code_challenge_method": {"S256"},
		"login_hint":            {loginHint},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
	}
	final := &trackedMetadataBody{Reader: strings.NewReader(parResponseJSON)}
	var previousID string
	var attempts int
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()
		attempts++
		if req.Method != http.MethodPost || req.URL.String() != dpopEndpoint {
			t.Fatalf("unexpected request: %s %s", req.Method, req.URL)
		}
		if req.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || req.Header.Get("Accept") != "application/json" {
			t.Error("expected a form POST accepting JSON")
		}
		proof := verifyDPoPProof(t, req.Header.Get("DPoP"), &transaction.DPoPKey().PublicKey)
		if req.Header.Get("Authorization") != "" || proof.AccessTokenHash != "" {
			t.Error("PAR must not use an access token")
		}
		if err := req.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if len(req.PostForm["client_assertion"]) != 1 {
			t.Fatal("expected one client assertion")
		}
		var claims model.ClientAssertionClaims
		verifyJWTClaims(t, req.PostForm.Get("client_assertion"), &signingKey.PublicKey, &claims)
		if claims.Issuer != transaction.ClientID || claims.Subject != transaction.ClientID ||
			claims.Audience != transaction.AuthorizationContext.AuthorizationServer.Issuer {
			t.Error("client assertion was not bound to the client and issuer")
		}
		if claims.JWTID == "" || claims.JWTID == previousID {
			t.Error("expected a fresh client assertion JWT ID on each attempt")
		}
		previousID = claims.JWTID
		req.PostForm.Del("client_assertion")
		if !reflect.DeepEqual(req.PostForm, wantForm) {
			t.Errorf("unexpected PAR form on attempt %d: %v", attempts, req.PostForm)
		}
		if attempts == 1 {
			return dpopResponse(http.StatusBadRequest, "challenge", io.NopCloser(strings.NewReader(dpopChallenge))), nil
		}
		if proof.Nonce != "challenge" {
			t.Errorf("retry nonce = %q, want challenge", proof.Nonce)
		}
		return dpopResponse(http.StatusCreated, "latest", final), nil
	}))

	got, err := client.pushAuthorizationRequest(t.Context(), transaction, signingKey, loginHint)
	if err != nil || got == nil || got.RequestURI != "urn:ietf:params:oauth:request_uri:abc123" || got.ExpiresIn != 90 {
		t.Fatalf("got (%+v, %v), want a valid PAR response", got, err)
	}
	if attempts != 2 || !final.closed {
		t.Errorf("attempts = %d, final response closed = %t", attempts, final.closed)
	}
	if transaction.ClientSigningKeyID == "" {
		t.Error("PAR did not retain the client signing key ID")
	}
	if nonce, err := transaction.DPoPNonces().Get(dpopEndpoint); err != nil || nonce != "latest" {
		t.Errorf("transaction nonce = (%q, %v), want latest", nonce, err)
	}
}

func TestPushAuthorizationRequestExpiresDuringChallenge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transaction := testPARTransaction(t)
		transaction.ExpiresAt = time.Now().Add(time.Second)
		challenge := &trackedMetadataBody{Reader: strings.NewReader(dpopChallenge)}
		var attempts int
		client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
			req.Body.Close()
			attempts++
			if attempts > 1 {
				return nil, errors.New("retried an expired transaction")
			}
			time.Sleep(2 * time.Second) // Advance the test clock past the transaction deadline.
			return dpopResponse(http.StatusBadRequest, "challenge", challenge), nil
		}))
		got, err := client.pushAuthorizationRequest(t.Context(), transaction, testDPoPKey(t), "alice.example")
		if got != nil || !errors.Is(err, context.DeadlineExceeded) || !challenge.closed {
			t.Fatalf("got (%+v, %v), challenge closed = %t", got, err, challenge.closed)
		}
	})
}

func TestPushAuthorizationRequestInvalidInput(t *testing.T) {
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected HTTP request")
		return nil, nil
	}))
	transaction := testPARTransaction(t)
	key := testDPoPKey(t)
	expired, incomplete := *transaction, *transaction
	expired.ExpiresAt = time.Now()
	incomplete.PKCE.Challenge = ""
	for _, tt := range []struct {
		name        string
		transaction *model.AuthorizationTransaction
		key         *ecdsa.PrivateKey
	}{
		{"nil transaction", nil, key},
		{"expired transaction", &expired, key},
		{"missing challenge", &incomplete, key},
		{"missing signing key", transaction, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := client.pushAuthorizationRequest(t.Context(), tt.transaction, tt.key, "alice.example")
			if err == nil || got != nil {
				t.Fatalf("got (%+v, %v), want an error", got, err)
			}
		})
	}
}

func TestPushAuthorizationRequestResponseErrors(t *testing.T) {
	key := testDPoPKey(t)
	for _, tt := range []struct {
		name        string
		status      int
		contentType string
		body        io.Reader
		wantErr     string
	}{
		{"not created", 200, "application/json", strings.NewReader(parResponseJSON), "unexpected HTTP status 200"},
		{"wrong media type", 201, "text/plain", strings.NewReader(parResponseJSON), "Content-Type"},
		{"invalid media type", 201, "application/json; charset", strings.NewReader(parResponseJSON), "Content-Type"},
		{"read error", 201, "application/json", &failingBody{}, "read response"},
		{"oversized", 201, "application/json", strings.NewReader(parResponseJSON + strings.Repeat(" ", maxPARResponseSize)), "response body exceeds"},
		{"invalid response", 201, "application/json", strings.NewReader(`{"request_uri":"urn:test"}`), "expires_in"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := &trackedMetadataBody{Reader: tt.body}
			client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
				req.Body.Close()
				resp := dpopResponse(tt.status, "nonce", body)
				resp.Header.Set("Content-Type", tt.contentType)
				return resp, nil
			}))
			got, err := client.pushAuthorizationRequest(t.Context(), testPARTransaction(t), key, "alice.example")
			if got != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("got (%+v, %v), want an error containing %q", got, err, tt.wantErr)
			}
			if !body.closed || body.bytesRead > maxPARResponseSize+1 {
				t.Errorf("body closed = %t, read %d bytes", body.closed, body.bytesRead)
			}
		})
	}
}
