package client

import (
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

func tokenNonceChallenge(
	t *testing.T,
	wantForm url.Values,
	issuer, initialNonce string,
	signingKey, dpopKey *ecdsa.PrivateKey,
) roundTripFunc {
	t.Helper()
	challenge := &trackedMetadataBody{Reader: strings.NewReader(dpopChallenge)}
	final := &trackedMetadataBody{Reader: strings.NewReader(tokenResponseJSON)}
	var attempts int
	var lastProofID, lastAssertionID string
	t.Cleanup(func() {
		if attempts != 2 || !challenge.closed || !final.closed {
			t.Errorf("expected two attempts with closed bodies, got %d attempts, closed %t/%t", attempts, challenge.closed, final.closed)
		}
	})
	return func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()
		attempts++
		if attempts > 2 || req.Method != http.MethodPost || req.URL.String() != tokenEndpoint || req.GetBody != nil {
			t.Fatal("expected a non-replayable token endpoint POST")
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
		if assertion.Issuer != wantForm.Get("client_id") || assertion.Subject != assertion.Issuer || assertion.Audience != issuer {
			t.Fatal("incorrect assertion binding")
		}
		if proof.JWTID == "" || proof.JWTID == lastProofID || assertion.JWTID == "" || assertion.JWTID == lastAssertionID {
			t.Fatal("each attempt must use a fresh proof and assertion")
		}
		lastProofID, lastAssertionID = proof.JWTID, assertion.JWTID
		req.PostForm.Del("client_assertion")
		if !reflect.DeepEqual(req.PostForm, wantForm) {
			t.Fatal("unexpected token grant parameters")
		}
		if attempts == 1 {
			if proof.Nonce != initialNonce {
				t.Fatal("first attempt did not reuse the previous nonce")
			}
			return dpopResponse(http.StatusBadRequest, "challenge", challenge), nil
		}
		if !challenge.closed || proof.Nonce != "challenge" {
			t.Fatal("retry did not close the challenge and use its nonce")
		}
		return dpopResponse(http.StatusOK, "latest", final), nil
	}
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
	grant := tokenNonceChallenge(t, wantForm, tx.AuthorizationContext.AuthorizationServer.Issuer, "from-par", signingKey, dpopKey)
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() == dpopEndpoint {
			req.Body.Close()
			return dpopResponse(http.StatusCreated, "from-par", io.NopCloser(strings.NewReader(parResponseJSON))), nil
		}
		return grant(req)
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
	if !reflect.DeepEqual(got.TokenResponse, want) {
		t.Fatal("expected the complete token response after one retry")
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

func TestTokenEndpointErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		code    string
		invalid bool
	}{
		{"grant", 400, `{"error":"invalid_grant","error_description":"private-details","error_uri":"private-url"}`, "invalid_grant", true},
		{"client", 401, `{"error":"invalid_client"}`, "invalid_client", false},
		{"transient", 503, `{"error":"temporarily_unavailable"}`, "temporarily_unavailable", false},
		{"conflicting status", 503, `{"error":"invalid_grant"}`, "invalid_grant", false},
		{"wrong case", 400, `{"Error":"invalid_grant"}`, "", false},
		{"nested", 400, `{"details":{"error":"invalid_grant"}}`, "", false},
		{"untrusted code", 400, `{"error":"private-code"}`, "private-code", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &trackedMetadataBody{Reader: strings.NewReader(tc.body)}
			client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
				req.Body.Close()
				return dpopResponse(tc.status, "nonce", body), nil
			}))
			client.signingKey = testDPoPKey(t)
			tokens, err := client.exchangeAuthorizationCode(t.Context(), testTokenTransaction(t), "private-code")
			var endpoint *model.TokenEndpointError
			if tokens != nil || !errors.As(err, &endpoint) || endpoint.StatusCode != tc.status || endpoint.Code != tc.code {
				t.Fatal("did not preserve the token endpoint status and OAuth error code")
			}
			if errors.Is(err, model.ErrInvalidGrant) != tc.invalid || strings.Contains(err.Error(), "private-") || !body.closed {
				t.Error("incorrect error classification, redaction or body cleanup")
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
	unknown, boundSignup := *tx, *tx
	unknown.Flow = ""
	boundSignup.Flow = model.FlowSignUp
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
		{"unknown flow", &unknown, "code"},
		{"signup with expected DID", &boundSignup, "code"},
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
