package client

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/apogeekit/airlock/model"
)

const (
	tokenEndpoint     = "https://auth.example/token?tenant=one"
	tokenResponseJSON = `{
		"access_token":"sensitive-access", "token_type":"DPoP", "expires_in":3600,
		"refresh_token":"sensitive-refresh", "scope":"atproto", "sub":"did:web:alice.example.com"
	}`
)

func testTokenTransaction(t *testing.T) *model.AuthorizationTransaction {
	t.Helper()
	tx := testPARTransaction(t)
	tx.AuthorizationContext.Identity.DID = "did:web:alice.example.com"
	tx.AuthorizationContext.AuthorizationServer.TokenEndpoint = tokenEndpoint
	return tx
}

func TestExchangeAuthorizationCodeNonceRetry(t *testing.T) {
	const code = "sensitive+code%2B&more=1"
	tx := testTokenTransaction(t)
	signingKey := testDPoPKey(t)
	dpopKey, nonces := tx.DPoPKey(), tx.DPoPNonces()
	wantForm := url.Values{
		"grant_type":            {"authorization_code"},
		"code":                  {code},
		"client_id":             {tx.ClientID},
		"redirect_uri":          {tx.RedirectURI},
		"code_verifier":         {tx.PKCE.Verifier},
		"client_assertion_type": {jwtBearerAssertionType},
	}
	challenge := &trackedMetadataBody{Reader: strings.NewReader(dpopChallenge)}
	final := &trackedMetadataBody{Reader: strings.NewReader(tokenResponseJSON)}
	var attempts int
	var lastProofID, lastAssertionID string
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()
		if req.URL.String() == dpopEndpoint {
			return dpopResponse(http.StatusCreated, "from-par", io.NopCloser(strings.NewReader(parResponseJSON))), nil
		}
		attempts++
		if attempts > 2 || req.Method != http.MethodPost || req.URL.String() != tokenEndpoint {
			t.Fatal("unexpected token request")
		}
		if req.GetBody != nil {
			t.Error("transport must not be able to replay the code")
		}
		if req.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || req.Header.Get("Accept") != "application/json" {
			t.Error("expected a form POST accepting JSON")
		}
		proof := verifyDPoPProof(t, req.Header.Get("DPoP"), &dpopKey.PublicKey)
		if req.Header.Get("Authorization") != "" || proof.AccessTokenHash != "" ||
			proof.HTTPMethod != http.MethodPost || proof.TargetURI != "https://auth.example/token" {
			t.Fatal("incorrect token endpoint proof binding")
		}
		if err := req.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if len(req.PostForm["client_assertion"]) != 1 {
			t.Fatal("expected one client assertion")
		}
		var assertion model.ClientAssertionClaims
		verifyJWTClaims(t, req.PostForm.Get("client_assertion"), &signingKey.PublicKey, &assertion)
		if assertion.Issuer != tx.ClientID || assertion.Subject != tx.ClientID ||
			assertion.Audience != tx.AuthorizationContext.AuthorizationServer.Issuer {
			t.Fatal("incorrect assertion binding")
		}
		if proof.JWTID == "" || proof.JWTID == lastProofID || assertion.JWTID == "" || assertion.JWTID == lastAssertionID {
			t.Fatal("each attempt must use a fresh proof and assertion")
		}
		lastProofID, lastAssertionID = proof.JWTID, assertion.JWTID
		req.PostForm.Del("client_assertion")
		if !reflect.DeepEqual(req.PostForm, wantForm) {
			t.Fatal("token form did not contain exactly the authorization code grant parameters")
		}
		if attempts == 1 {
			if proof.Nonce != "from-par" {
				t.Fatal("first attempt did not reuse the PAR nonce")
			}
			return dpopResponse(http.StatusBadRequest, "challenge", challenge), nil
		}
		if !challenge.closed || proof.Nonce != "challenge" {
			t.Fatal("retry did not close the challenge and use its nonce")
		}
		return dpopResponse(http.StatusOK, "latest", final), nil
	}))
	client.signingKey = signingKey
	if _, err := client.pushAuthorizationRequest(t.Context(), tx, signingKey, "alice.example.com"); err != nil {
		t.Fatal(err)
	}
	got, err := client.exchangeAuthorizationCode(t.Context(), tx, code)
	if err != nil {
		t.Fatal(err)
	}
	// The account granted only atproto, not the requested transition:generic.
	want := &model.TokenResponse{
		AccessToken: "sensitive-access", TokenType: "DPoP", ExpiresIn: new(int64(3600)),
		RefreshToken: "sensitive-refresh", Scope: "atproto", Subject: tx.AuthorizationContext.Identity.DID,
	}
	if !reflect.DeepEqual(got, want) || attempts != 2 || !final.closed {
		t.Fatalf("expected the complete response after one retry; attempts = %d, closed = %t", attempts, final.closed)
	}
	if tx.Scope != "atproto transition:generic" {
		t.Error("exchange overwrote the originally requested scopes")
	}
	if nonce, err := nonces.Get(tokenEndpoint); err != nil || nonce != "latest" {
		t.Fatal("final nonce was not saved in the original transaction's store")
	}
}

func TestExchangeAuthorizationCodeDoesNotRetryTransportFailure(t *testing.T) {
	var attempts int
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		attempts++
		io.Copy(io.Discard, req.Body)
		req.Body.Close()
		return nil, io.ErrUnexpectedEOF
	}))
	client.signingKey = testDPoPKey(t)
	got, err := client.exchangeAuthorizationCode(t.Context(), testTokenTransaction(t), "code")
	if got != nil || !errors.Is(err, io.ErrUnexpectedEOF) || attempts != 1 {
		t.Fatalf("got tokens %t, error %v, attempts %d; want one failed attempt", got != nil, err, attempts)
	}
}

func TestExchangeAuthorizationCodeResponseErrors(t *testing.T) {
	for _, tt := range []struct {
		name        string
		status      int
		contentType string
		body        io.Reader
		wantErr     string
	}{
		{"not OK", 201, "application/json", strings.NewReader(tokenResponseJSON), "unexpected HTTP status 201"},
		{"invalid grant", 400, "application/json", strings.NewReader(`{"error":"invalid_grant"}`), "unexpected HTTP status 400"},
		{"unavailable", 503, "application/json", strings.NewReader(tokenResponseJSON), "unexpected HTTP status 503"},
		{"wrong media type", 200, "text/plain", strings.NewReader(tokenResponseJSON), "Content-Type"},
		{"read error", 200, "application/json", &failingBody{}, "read response"},
		{"oversized", 200, "application/json", strings.NewReader(tokenResponseJSON + strings.Repeat(" ", maxTokenResponseSize)), "exceeds"},
		{"invalid JSON", 200, "application/json", strings.NewReader(tokenResponseJSON + `{}`), "token response"},
		{"wrong account", 200, "application/json", strings.NewReader(strings.Replace(tokenResponseJSON, "alice", "bob", 1)), "subject"},
		{"account differs in case", 200, "application/json", strings.NewReader(strings.Replace(tokenResponseJSON, "alice", "Alice", 1)), "subject"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := &trackedMetadataBody{Reader: tt.body}
			var attempts int
			client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
				req.Body.Close()
				attempts++
				resp := dpopResponse(tt.status, "nonce", body)
				resp.Header.Set("Content-Type", tt.contentType)
				return resp, nil
			}))
			client.signingKey = testDPoPKey(t)
			got, err := client.exchangeAuthorizationCode(t.Context(), testTokenTransaction(t), "sensitive-code")
			if got != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("got tokens %t, error %v; want only a safe error containing %q", got != nil, err, tt.wantErr)
			}
			if attempts != 1 || !body.closed || body.bytesRead > maxTokenResponseSize+1 {
				t.Errorf("attempts = %d, closed = %t, read %d bytes", attempts, body.closed, body.bytesRead)
			}
		})
	}
}

func TestExchangeAuthorizationCodeInvalidInput(t *testing.T) {
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected HTTP request")
		return nil, nil
	}))
	client.signingKey = testDPoPKey(t)
	tx := testTokenTransaction(t)
	expired, missingVerifier, missingAccount := *tx, *tx, *tx
	expired.ExpiresAt = time.Now()
	missingVerifier.PKCE.Verifier = ""
	missingAccount.AuthorizationContext.Identity.DID = ""
	invalidEndpoint, wrongKey := *tx, *tx
	invalidEndpoint.AuthorizationContext.AuthorizationServer.TokenEndpoint = "http://auth.example/token"
	wrongKey.ClientSigningKeyID = "different-key"
	for _, tt := range []struct {
		name string
		tx   *model.AuthorizationTransaction
		code string
	}{
		{"nil transaction", nil, "code"},
		{"expired transaction", &expired, "code"},
		{"missing code", tx, ""},
		{"missing verifier", &missingVerifier, "code"},
		{"missing account", &missingAccount, "code"},
		{"insecure endpoint", &invalidEndpoint, "code"},
		{"different signing key", &wrongKey, "code"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := client.exchangeAuthorizationCode(t.Context(), tt.tx, tt.code); got != nil || err == nil {
				t.Fatalf("got tokens %t, error %v; want an error", got != nil, err)
			}
		})
	}
}
