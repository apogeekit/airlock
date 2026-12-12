package client

import (
	"crypto/ecdsa"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apogeekit/airlock/model"
)

const parSuccess = `{"request_uri":"urn:example:request","expires_in":90}`

func newPARTestTransaction(t *testing.T, endpoint string) *model.AuthorizationTransaction {
	t.Helper()
	authorization := &model.AuthorizationContext{
		AuthorizationServer: model.AuthorizationServerMetadata{
			Issuer:                             "https://auth.example",
			PushedAuthorizationRequestEndpoint: endpoint,
		},
	}
	client := &model.ClientMetadata{
		ClientID:     "https://app.example/oauth/client-metadata.json",
		RedirectURIs: []string{"https://app.example/oauth/callback?next=%2Fhome&mode=a+b"},
		Scope:        "atproto transition:generic",
	}
	transaction, err := model.NewAuthorizationTransaction(authorization, client, client.Scope)
	if err != nil {
		t.Fatal(err)
	}
	return transaction
}

func TestPushAuthorizationRequestNonceRetry(t *testing.T) {
	type attempt struct {
		form  url.Values
		proof string
	}
	attempts := make(chan attempt, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost || req.URL.RequestURI() != "/par?tenant=one" {
			t.Errorf("unexpected request: %s %s", req.Method, req.URL.RequestURI())
		}
		if req.Header.Get("Content-Type") != "application/x-www-form-urlencoded" ||
			req.Header.Get("Accept") != "application/json" || req.Header.Values("Authorization") != nil {
			t.Error("expected a form POST accepting JSON without an Authorization header")
		}
		if err := req.ParseForm(); err != nil {
			t.Error(err)
		}
		attempts <- attempt{req.PostForm, req.Header.Get("DPoP")}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if len(attempts) == 1 {
			w.Header().Set("DPoP-Nonce", "challenge")
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, dpopChallenge)
			return
		}
		w.Header().Set("DPoP-Nonce", "latest")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, parSuccess)
	}))
	defer server.Close()

	client := newHTTPOnlyTestClient(t, server.Client().Transport)
	transaction := newPARTestTransaction(t, server.URL+"/par?tenant=one")
	signingKey := testDPoPKey(t)
	const hint = "did:web:alice.example%3A8443:users:alice"
	want := url.Values{
		"client_id":             {transaction.ClientID},
		"response_type":         {"code"},
		"redirect_uri":          {transaction.RedirectURI},
		"scope":                 {transaction.Scope},
		"state":                 {transaction.State},
		"code_challenge":        {transaction.PKCE.Challenge},
		"code_challenge_method": {"S256"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"login_hint":            {hint},
	}
	got, err := client.pushAuthorizationRequest(t.Context(), transaction, signingKey, hint)
	if err != nil || got == nil || got.RequestURI != "urn:example:request" || got.ExpiresIn != 90 {
		t.Fatalf("pushAuthorizationRequest = (%+v, %v)", got, err)
	}
	if len(attempts) != 2 {
		t.Fatalf("got %d attempts, want 2", len(attempts))
	}
	var assertionID, proofID string
	for _, nonce := range []string{"", "challenge"} {
		req := <-attempts
		if len(req.form["client_assertion"]) != 1 {
			t.Fatal("expected exactly one client assertion")
		}
		var assertion model.ClientAssertionClaims
		verifySignedJWT(t, req.form.Get("client_assertion"), &signingKey.PublicKey, &assertion)
		if assertion.Issuer != transaction.ClientID || assertion.Subject != transaction.ClientID ||
			assertion.Audience != transaction.AuthorizationContext.AuthorizationServer.Issuer {
			t.Errorf("unexpected assertion claims: %+v", assertion)
		}
		req.form.Del("client_assertion")
		if !reflect.DeepEqual(req.form, want) {
			t.Errorf("form = %v, want %v", req.form, want)
		}
		proof := verifyDPoPProof(t, req.proof, &transaction.DPoPKey().PublicKey)
		if proof.HTTPMethod != http.MethodPost || proof.TargetURI != server.URL+"/par" ||
			proof.Nonce != nonce || proof.AccessTokenHash != "" {
			t.Errorf("unexpected DPoP binding: %+v, want nonce %q and no ath", proof, nonce)
		}
		if assertion.JWTID == "" || assertion.JWTID == assertionID || proof.JWTID == "" || proof.JWTID == proofID {
			t.Error("each attempt must have fresh assertion and proof IDs")
		}
		assertionID, proofID = assertion.JWTID, proof.JWTID
	}
	if got, err := transaction.DPoPNonces().Get(server.URL); err != nil || got != "latest" {
		t.Errorf("stored nonce = (%q, %v), want latest", got, err)
	}
}

func TestBuildPARRequestFactoryOmitsEmptyHint(t *testing.T) {
	build := buildPARRequestFactory(newPARTestTransaction(t, dpopEndpoint), testDPoPKey(t), "")
	req, err := build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer req.Body.Close()
	if err := req.ParseForm(); err != nil {
		t.Fatal(err)
	}
	if req.PostForm.Has("login_hint") || req.PostForm.Has("code_verifier") {
		t.Error("unexpected login hint or PKCE verifier")
	}
	if req.Header.Get("DPoP") != "" || req.Header.Get("Authorization") != "" {
		t.Error("only the executor should set DPoP and Authorization headers")
	}
}

func TestPushAuthorizationRequestExpiresDuringNonceChallenge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		transaction := newPARTestTransaction(t, dpopEndpoint)
		transaction.ExpiresAt = time.Now().Add(time.Second)
		var attempts int
		client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
			req.Body.Close()
			attempts++
			time.Sleep(2 * time.Second)
			return dpopResponse(http.StatusBadRequest, "challenge", io.NopCloser(strings.NewReader(dpopChallenge))), nil
		}))
		got, err := client.pushAuthorizationRequest(t.Context(), transaction, testDPoPKey(t), "")
		if got != nil || err == nil || attempts != 1 {
			t.Fatalf("got (%+v, %v) after %d attempts, want no retry after expiry", got, err, attempts)
		}
	})
}

func TestPushAuthorizationRequestRejectsInvalidInputsBeforeSending(t *testing.T) {
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid PAR input caused an HTTP request")
		return nil, nil
	}))
	key := testDPoPKey(t)
	transaction := newPARTestTransaction(t, dpopEndpoint)
	if got, err := client.pushAuthorizationRequest(t.Context(), nil, key, ""); got != nil || err == nil {
		t.Error("accepted a nil transaction")
	}
	for _, invalidKey := range []*ecdsa.PrivateKey{nil, {}} {
		if got, err := client.pushAuthorizationRequest(t.Context(), transaction, invalidKey, ""); got != nil || err == nil {
			t.Error("accepted an invalid application key")
		}
	}
	for _, tt := range []struct {
		name   string
		change func(*model.AuthorizationTransaction)
	}{
		{"expired", func(tx *model.AuthorizationTransaction) { tx.ExpiresAt = time.Now() }},
		{"missing client ID", func(tx *model.AuthorizationTransaction) { tx.ClientID = "" }},
		{"missing redirect URI", func(tx *model.AuthorizationTransaction) { tx.RedirectURI = "" }},
		{"missing scope", func(tx *model.AuthorizationTransaction) { tx.Scope = "" }},
		{"missing state", func(tx *model.AuthorizationTransaction) { tx.State = "" }},
		{"missing challenge", func(tx *model.AuthorizationTransaction) { tx.PKCE.Challenge = "" }},
		{"missing verifier", func(tx *model.AuthorizationTransaction) { tx.PKCE.Verifier = "" }},
		{"missing issuer", func(tx *model.AuthorizationTransaction) { tx.AuthorizationContext.AuthorizationServer.Issuer = "" }},
		{"missing PAR endpoint", func(tx *model.AuthorizationTransaction) {
			tx.AuthorizationContext.AuthorizationServer.PushedAuthorizationRequestEndpoint = ""
		}},
		{"invalid PAR endpoint", func(tx *model.AuthorizationTransaction) {
			tx.AuthorizationContext.AuthorizationServer.PushedAuthorizationRequestEndpoint = "https://auth.example/%zz"
		}},
		{"insecure PAR endpoint", func(tx *model.AuthorizationTransaction) {
			tx.AuthorizationContext.AuthorizationServer.PushedAuthorizationRequestEndpoint = "http://auth.example/par"
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tx := *transaction
			tt.change(&tx)
			if got, err := client.pushAuthorizationRequest(t.Context(), &tx, key, ""); got != nil || err == nil {
				t.Errorf("got (%+v, %v), want nil and an error", got, err)
			}
		})
	}
}

func TestPushAuthorizationRequestResponse(t *testing.T) {
	key := testDPoPKey(t)
	atLimit := parSuccess + strings.Repeat(" ", maxPARResponseSize-len(parSuccess))
	for _, tt := range []struct {
		name        string
		status      int
		contentType string
		body        io.Reader
		wantErr     string
	}{
		{"at limit", 201, "Application/JSON", strings.NewReader(atLimit), ""},
		{"oversized", 201, "application/json", strings.NewReader(atLimit + "  "), "exceeds"},
		{"read failure", 201, "application/json", &failingBody{}, "read response"},
		{"missing type", 201, "", strings.NewReader(parSuccess), "Content-Type"},
		{"wrong type", 201, "text/plain", strings.NewReader(parSuccess), "Content-Type"},
		{"missing URI", 201, "application/json", strings.NewReader(`{"expires_in":90}`), "request_uri"},
		{"bad expiration", 201, "application/json", strings.NewReader(`{"request_uri":"urn:a","expires_in":0}`), "expires_in"},
		{"not created", 200, "application/json", strings.NewReader(parSuccess), "status 200"},
		{"bad request", 400, "application/json", strings.NewReader(`{"error":"invalid_client"}`), "status 400"},
		{"server error", 500, "application/json", strings.NewReader(parSuccess), "status 500"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := &trackedMetadataBody{Reader: tt.body}
			client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
				req.Body.Close()
				resp := dpopResponse(tt.status, "nonce", body)
				resp.Header.Set("Content-Type", tt.contentType)
				return resp, nil
			}))
			got, err := client.pushAuthorizationRequest(t.Context(), newPARTestTransaction(t, dpopEndpoint), key, "")
			if tt.wantErr == "" {
				if err != nil || got == nil || got.RequestURI != "urn:example:request" || got.ExpiresIn != 90 {
					t.Errorf("got (%+v, %v), want a valid PAR response", got, err)
				}
			} else if got != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("got (%+v, %v), want nil and error containing %q", got, err, tt.wantErr)
			}
			if !body.closed || body.bytesRead > maxPARResponseSize+1 {
				t.Errorf("response body: closed = %t, read %d bytes", body.closed, body.bytesRead)
			}
		})
	}
}
