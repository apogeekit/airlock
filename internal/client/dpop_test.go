package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/apogeekit/airlock/internal/model"
)

const (
	dpopEndpoint  = "https://auth.example/par?tenant=one"
	dpopChallenge = `{"error":"use_dpop_nonce","error_description":"new nonce required"}`
)

func testDPoPKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := model.GenerateDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newDPoPTestRequest(ctx context.Context) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, http.MethodPost, dpopEndpoint, nil)
}

func dpopResponse(status int, nonce string, body io.ReadCloser) *http.Response {
	resp := &http.Response{StatusCode: status, Header: make(http.Header), Body: body}
	resp.Header.Set("Content-Type", "application/json; charset=utf-8")
	if nonce != "" {
		resp.Header.Set("DPoP-Nonce", nonce)
	}
	return resp
}

func verifyDPoPProof(t *testing.T, proof string, key *ecdsa.PublicKey) model.DPoPClaims {
	t.Helper()
	var claims model.DPoPClaims
	verifyJWTClaims(t, proof, key, &claims)
	return claims
}

func verifyJWTClaims(t *testing.T, token string, key *ecdsa.PublicKey, claims any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("expected a compact JWT")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatal("invalid ES256 signature encoding")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("JWT was not signed with the expected key")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(payload, claims); err != nil {
		t.Fatal(err)
	}
}

func TestSetDPoPHeadersReplacesFactoryCredentials(t *testing.T) {
	key := testDPoPKey(t)
	for _, tt := range []struct {
		name        string
		accessToken string
		wantAuth    []string
	}{
		{"no token", "", nil},
		{"with token", "access-token", []string{"DPoP access-token"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req, err := newDPoPTestRequest(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer stale")
			// A factory can also set noncanonical keys directly on the map.
			req.Header["authorization"] = []string{"Basic stale"}
			req.Header["DPoP"] = []string{"stale-proof"}
			if err := setDPoPHeaders(req, key, &model.DPoPNonceStore{}, tt.accessToken); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(req.Header.Values("Authorization"), tt.wantAuth) {
				t.Error("Authorization does not match the supplied access token")
			}
			if req.Header["authorization"] != nil || req.Header["DPoP"] != nil {
				t.Error("noncanonical factory credentials survived")
			}
			proof := verifyDPoPProof(t, req.Header.Get("DPoP"), &key.PublicKey)
			if tt.accessToken != "" && proof.AccessTokenHash != "Pxa-1wifRlPl7yG_0oJNfzqq7MelmOfonFgOFgapzFI" {
				t.Error("proof is not bound to the supplied access token")
			}
		})
	}
}

func TestSendDPoPRequestNonceRetry(t *testing.T) {
	key := testDPoPKey(t)
	proofs := make(chan string, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost || req.URL.RequestURI() != "/par?tenant=one" {
			t.Errorf("unexpected request: %s %s", req.Method, req.URL.RequestURI())
		}
		if req.Header.Get("Authorization") != "" {
			t.Error("unexpected access token at authorization server")
		}
		proofs <- req.Header.Get("DPoP")
		if req.PostFormValue("scope") != "atproto" {
			t.Error("missing form scope")
		}
		w.Header().Set("Content-Type", "application/json")
		switch assertion := req.PostFormValue("client_assertion"); assertion {
		case "assertion-1":
			w.Header().Set("DPoP-Nonce", "challenge")
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, dpopChallenge)
		case "assertion-2":
			w.Header().Set("DPoP-Nonce", "latest")
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"request_uri":"urn:example"}`)
		default:
			t.Errorf("unexpected client assertion %q", assertion)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()

	client := newHTTPOnlyTestClient(t, server.Client().Transport)
	var nonces model.DPoPNonceStore
	if err := nonces.Set(server.URL+"/token", "previous"); err != nil {
		t.Fatal(err)
	}
	var builds int
	build := func(ctx context.Context) (*http.Request, error) {
		builds++
		if builds > 2 {
			t.Fatal("unexpected additional attempt")
		}
		body := fmt.Sprintf("client_assertion=assertion-%d&scope=atproto", builds)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/par?tenant=one", strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return req, nil
	}
	resp, err := sendDPoPRequest(t.Context(), client.httpClient.Do, key, &nonces, "", build)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if builds != 2 || len(proofs) != 2 || resp.StatusCode != http.StatusCreated {
		t.Fatalf("builds = %d, attempts = %d, status = %d", builds, len(proofs), resp.StatusCode)
	}
	var previousID string
	for _, wantNonce := range []string{"previous", "challenge"} {
		claims := verifyDPoPProof(t, <-proofs, &key.PublicKey)
		if claims.HTTPMethod != http.MethodPost || claims.TargetURI != server.URL+"/par" ||
			claims.AccessTokenHash != "" || claims.Nonce != wantNonce {
			t.Fatalf("unexpected request binding: %+v, want nonce %q", claims, wantNonce)
		}
		if claims.JWTID == "" || claims.JWTID == previousID {
			t.Fatal("expected a fresh jti on each attempt")
		}
		previousID = claims.JWTID
	}
	if got, err := nonces.Get(server.URL); err != nil || got != "latest" {
		t.Errorf("stored nonce = (%q, %v), want latest", got, err)
	}
}

func TestSendDPoPRequestFinalResponse(t *testing.T) {
	key := testDPoPKey(t)
	for _, tt := range []struct {
		name     string
		status   int
		body     string
		attempts int
	}{
		{"success", http.StatusOK, `{"ok":true}`, 1},
		{"repeated challenge", http.StatusBadRequest, dpopChallenge, 2},
		{"other OAuth error", http.StatusBadRequest, ` {"error":"invalid_client","detail":"use_dpop_nonce"} `, 1},
		{"nested error", http.StatusBadRequest, `{"error":"invalid_client","details":{"error":"use_dpop_nonce"}}`, 1},
		{"wrong case", http.StatusBadRequest, `{"Error":"use_dpop_nonce"}`, 1},
		{"non-string error", http.StatusBadRequest, `{"error":123}`, 1},
		{"null response", http.StatusBadRequest, `null`, 1},
		{"resource server", http.StatusUnauthorized, dpopChallenge, 1},
		{"server error", http.StatusInternalServerError, dpopChallenge, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var nonces model.DPoPNonceStore
			var final *trackedMetadataBody
			var attempts int
			client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
				attempts++
				if attempts > tt.attempts {
					t.Fatal("unexpected retry")
				}
				if final != nil && !final.closed {
					t.Error("previous response still open on retry")
				}
				if req.Header.Get("Authorization") != "" || req.Header.Get("DPoP") == "" {
					t.Error("expected a proof without authorization")
				}
				final = &trackedMetadataBody{Reader: strings.NewReader(tt.body)}
				resp := dpopResponse(tt.status, fmt.Sprintf("nonce-%d", attempts), final)
				if tt.status == http.StatusUnauthorized {
					resp.Header.Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
				}
				return resp, nil
			}))
			resp, err := sendDPoPRequest(t.Context(), client.httpClient.Do, key, &nonces, "", newDPoPTestRequest)
			if err != nil {
				t.Fatal(err)
			}
			if attempts != tt.attempts || resp.StatusCode != tt.status || final.closed {
				t.Errorf("attempts = %d, status = %d, closed = %t", attempts, resp.StatusCode, final.closed)
			}
			if (tt.status != http.StatusBadRequest || attempts == 2) && final.bytesRead != 0 {
				t.Error("inspected a response that could not trigger a retry")
			}
			got, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(got) != tt.body || !final.closed {
				t.Errorf("final body = (%q, %v), closed = %t", got, err, final.closed)
			}
			if got, err := nonces.Get(dpopEndpoint); err != nil || got != fmt.Sprintf("nonce-%d", tt.attempts) {
				t.Errorf("stored nonce = (%q, %v), want nonce-%d", got, err, tt.attempts)
			}
		})
	}
}

func TestSendDPoPRequestRejectsInvalidResponse(t *testing.T) {
	key := testDPoPKey(t)
	for _, tt := range []struct {
		name   string
		status int
		nonce  string
		body   io.Reader
	}{
		{"success without nonce", http.StatusOK, "", strings.NewReader(`{}`)},
		{"challenge without nonce", http.StatusBadRequest, "", strings.NewReader(dpopChallenge)},
		{"invalid nonce", http.StatusOK, "two tokens", strings.NewReader(`{}`)},
		{"truncated challenge", http.StatusBadRequest, "valid", strings.NewReader(`{"error":"use_dpop_nonce"`)},
		{"trailing JSON", http.StatusBadRequest, "valid", strings.NewReader(dpopChallenge + `{}`)},
		{"number overflow", http.StatusBadRequest, "valid", strings.NewReader(`{"error":"use_dpop_nonce","detail":1e1000}`)},
		{"challenge last", http.StatusBadRequest, "valid", strings.NewReader(`{"error":"invalid_client","error":"use_dpop_nonce"}`)},
		{"challenge first", http.StatusBadRequest, "valid", strings.NewReader(`{"error":"use_dpop_nonce","error":"invalid_client"}`)},
		{"identical errors", http.StatusBadRequest, "valid", strings.NewReader(`{"error":"use_dpop_nonce","error":"use_dpop_nonce"}`)},
		{"escaped duplicate", http.StatusBadRequest, "valid", strings.NewReader(`{"error":"","e\u0072ror":"use_dpop_nonce"}`)},
		{"read failure", http.StatusBadRequest, "valid", &failingBody{}},
		{"oversized error", http.StatusBadRequest, "valid", strings.NewReader(dpopChallenge + strings.Repeat(" ", maxOAuthErrorSize*2))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := &trackedMetadataBody{Reader: tt.body}
			var attempts int
			client := newHTTPOnlyTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
				attempts++
				return dpopResponse(tt.status, tt.nonce, body), nil
			}))
			resp, err := sendDPoPRequest(t.Context(), client.httpClient.Do, key, &model.DPoPNonceStore{}, "", newDPoPTestRequest)
			if err == nil || resp != nil || attempts != 1 {
				t.Fatalf("got (%v, %v) after %d attempts, want one failed attempt", resp, err, attempts)
			}
			if !body.closed || body.bytesRead > maxOAuthErrorSize+1 {
				t.Errorf("discarded body: closed = %t, read %d bytes", body.closed, body.bytesRead)
			}
		})
	}
}

func TestSendDPoPRequestRejectsChangedRetry(t *testing.T) {
	key := testDPoPKey(t)
	for _, tt := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"method", func(r *http.Request) { r.Method = http.MethodGet }},
		{"origin", func(r *http.Request) { r.URL.Host, r.Host = "other.example", "other.example" }},
		{"path", func(r *http.Request) { r.URL.Path = "/token" }},
		{"relative path with same URL string", func(r *http.Request) { r.URL.Path = "par" }},
		{"query", func(r *http.Request) { r.URL.RawQuery = "tenant=two" }},
		{"host override", func(r *http.Request) { r.Host = "other.example" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var builds int
			unsent := &trackedMetadataBody{Reader: strings.NewReader("unused")}
			client := newHTTPOnlyTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
				if builds != 1 {
					t.Fatal("sent a changed request")
				}
				return dpopResponse(http.StatusBadRequest, "new", io.NopCloser(strings.NewReader(dpopChallenge))), nil
			}))
			build := func(ctx context.Context) (*http.Request, error) {
				builds++
				req, err := newDPoPTestRequest(ctx)
				if err == nil && builds == 2 {
					tt.change(req)
					req.Body = unsent
				}
				return req, err
			}
			resp, err := sendDPoPRequest(t.Context(), client.httpClient.Do, key, &model.DPoPNonceStore{}, "", build)
			if err == nil || resp != nil || builds != 2 || !unsent.closed {
				t.Fatalf("got (%v, %v), builds = %d, unsent body closed = %t", resp, err, builds, unsent.closed)
			}
		})
	}
}

func TestSendDPoPRequestStopsBeforeSending(t *testing.T) {
	key := testDPoPKey(t)
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected HTTP request")
		return nil, nil
	}))
	t.Run("already canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		build := func(context.Context) (*http.Request, error) {
			t.Fatal("called factory after cancellation")
			return nil, nil
		}
		resp, err := sendDPoPRequest(ctx, client.httpClient.Do, key, &model.DPoPNonceStore{}, "", build)
		if resp != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("got (%v, %v), want cancellation", resp, err)
		}
	})

	failure := errors.New("factory failed")
	for _, tt := range []struct {
		name     string
		buildErr error
		wantErr  error
	}{
		{"factory error", failure, failure},
		{"canceled during build", nil, context.Canceled},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			body := &trackedMetadataBody{Reader: strings.NewReader("unused")}
			build := func(ctx context.Context) (*http.Request, error) {
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, dpopEndpoint, body)
				if err != nil {
					t.Fatal(err)
				}
				if tt.buildErr == nil {
					cancel()
				}
				return req, tt.buildErr
			}
			resp, err := sendDPoPRequest(ctx, client.httpClient.Do, key, &model.DPoPNonceStore{}, "", build)
			if resp != nil || !errors.Is(err, tt.wantErr) || !body.closed {
				t.Fatalf("got (%v, %v), unsent body closed = %t", resp, err, body.closed)
			}
		})
	}
}

func TestSendDPoPRequestNetworkFailure(t *testing.T) {
	failure := errors.New("network failure")
	var attempts int
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		attempts++
		return nil, failure
	}))
	resp, err := sendDPoPRequest(t.Context(), client.httpClient.Do, testDPoPKey(t), &model.DPoPNonceStore{}, "", newDPoPTestRequest)
	if resp != nil || !errors.Is(err, failure) || attempts != 1 {
		t.Fatalf("got (%v, %v) after %d attempts, want one network failure", resp, err, attempts)
	}
}

func TestSendDPoPRequestCanceledOnChallenge(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	body := &trackedMetadataBody{Reader: strings.NewReader(dpopChallenge)}
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		cancel()
		return dpopResponse(http.StatusBadRequest, "new", body), nil
	}))
	var builds int
	build := func(ctx context.Context) (*http.Request, error) {
		builds++
		return newDPoPTestRequest(ctx)
	}
	resp, err := sendDPoPRequest(ctx, client.httpClient.Do, testDPoPKey(t), &model.DPoPNonceStore{}, "", build)
	if resp != nil || !errors.Is(err, context.Canceled) || builds != 1 || !body.closed {
		t.Fatalf("got (%v, %v), builds = %d, challenge closed = %t", resp, err, builds, body.closed)
	}
}
