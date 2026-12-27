package client

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apogeekit/airlock/internal/httpclient"
	"github.com/apogeekit/airlock/internal/model"
	"github.com/apogeekit/airlock/storage"
)

type recordingTransactionStore struct {
	storage.MemoryTransactionStore
	saves        int
	saveErr      error
	saveDeadline time.Time
	ackDelay     time.Duration
}

func (s *recordingTransactionStore) Save(ctx context.Context, sessionID string, transaction *model.AuthorizationTransaction) error {
	s.saves++
	s.saveDeadline, _ = ctx.Deadline()
	if s.saveErr != nil {
		return s.saveErr
	}
	if err := s.MemoryTransactionStore.Save(ctx, sessionID, transaction); err != nil {
		return err
	}
	// Simulate a successful commit acknowledged even after cancellation.
	time.Sleep(s.ackDelay)
	return nil
}

func TestStartAuthorizationValidatesBeforeDiscovery(t *testing.T) {
	resolver := txtResolverFunc(func(context.Context, string) ([]string, error) {
		t.Fatal("unexpected DNS lookup")
		return nil, nil
	})
	httpClient := httpclient.NewHttpClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected HTTP request")
		return nil, nil
	}))
	discoveryOnly, err := New(httpClient, resolver)
	if err != nil {
		t.Fatal(err)
	}
	metadata, key := testClientCredentials(t)
	store := &recordingTransactionStore{}
	client, err := New(httpClient, resolver, WithAuthorization(metadata, key, store))
	if err != nil {
		t.Fatal(err)
	}
	const handle = "alice.example.com"
	for _, tt := range []struct {
		name      string
		client    *Client
		handle    string
		scope     string
		sessionID string
	}{
		{"unconfigured", discoveryOnly, handle, "atproto", "browser"},
		{"missing session", client, handle, "atproto", ""},
		{"blank session", client, handle, "atproto", " \t"},
		{"missing handle", client, "", "atproto", "browser"},
		{"invalid handle", client, "alice", "atproto", "browser"},
		{"missing scope", client, handle, "", "browser"},
		{"missing atproto", client, handle, "transition:generic", "browser"},
		{"undeclared scope", client, handle, "atproto transition:email", "browser"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := tt.client.StartAuthorization(t.Context(), tt.handle, tt.scope, tt.sessionID); got != "" || err == nil {
				t.Fatalf("got URL %t, error %v; want no URL and an error", got != "", err)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := client.StartAuthorization(ctx, handle, "atproto", "browser"); got != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("canceled login: got URL %t, error %v", got != "", err)
	}
	if store.saves != 0 {
		t.Errorf("saved %d invalid logins", store.saves)
	}
}

func newAuthorizationTestClient(t *testing.T, server string, post roundTripFunc, option ClientOption) *Client {
	t.Helper()
	resolver := txtResolverFunc(func(_ context.Context, name string) ([]string, error) {
		if name != "_atproto.alice.example.com." {
			t.Fatalf("unexpected TXT lookup: %s", name)
		}
		return []string{"did=did:web:alice.example.com"}, nil
	})
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		var body string
		switch req.URL.String() {
		case "https://alice.example.com/.well-known/atproto-did":
			return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
		case "https://alice.example.com/.well-known/did.json":
			body = `{
				"id":"did:web:alice.example.com", "alsoKnownAs":["at://alice.example.com"],
				"service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"https://pds.example"}]
			}`
		case "https://pds.example/.well-known/oauth-protected-resource":
			body = `{"resource":"https://pds.example","authorization_servers":["https://issuer.example"]}`
		case "https://issuer.example/.well-known/oauth-authorization-server":
			body = server
		case "https://auth.example/par", "https://auth.example/token":
			defer req.Body.Close()
			if err := req.ParseForm(); err != nil {
				t.Fatal(err)
			}
			return post(req)
		default:
			t.Fatalf("unexpected request to %s", req.URL)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})
	client, err := New(httpclient.NewHttpClient(transport), resolver, option)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestStartAuthorization(t *testing.T) {
	const (
		handle    = "Alice.Example.COM"
		did       = "did:web:alice.example.com"
		issuer    = "https://issuer.example"
		sessionID = "browser-session"
		scope     = "atproto"
	)
	server := authorizationServerMetadataJSON(issuer)
	conflict := strings.Replace(server, "/authorize\"", "/authorize?state=conflict\"", 1)
	type parReply struct {
		status int
		nonce  string
		body   string
		err    error
	}
	created := parReply{status: http.StatusCreated, nonce: "latest", body: parResponseJSON}
	challenge := parReply{status: http.StatusBadRequest, nonce: "challenge", body: dpopChallenge}
	rejected := parReply{status: http.StatusBadRequest, nonce: "latest", body: `{"error":"invalid_request"}`}
	transportErr := errors.New("PAR transport failed")
	saveErr := errors.New("store unavailable")
	for _, tt := range []struct {
		name      string
		server    string
		par       []parReply
		saveErr   error
		wantSaves int
		wantErr   string
	}{
		{"success", server, []parReply{created}, nil, 1, ""},
		{"success after nonce challenge", server, []parReply{challenge, created}, nil, 1, ""},
		{"discovery fails", `{}`, nil, nil, 0, "discover authorization"},
		{"PAR transport fails", server, []parReply{{err: transportErr}}, nil, 0, "DPoP request failed"},
		{"PAR rejected", server, []parReply{rejected}, nil, 0, "unexpected HTTP status 400"},
		{"PAR retry rejected", server, []parReply{challenge, rejected}, nil, 0, "unexpected HTTP status 400"},
		{"PAR missing nonce", server, []parReply{{status: http.StatusCreated, body: parResponseJSON}}, nil, 0, "DPoP-Nonce"},
		{"PAR invalid body", server, []parReply{{status: http.StatusCreated, nonce: "latest", body: `{}`}}, nil, 0, "request_uri"},
		{"redirect conflicts", conflict, []parReply{created}, nil, 0, "conflicting parameter"},
		{"persistence fails", server, []parReply{created}, saveErr, 1, "save transaction"},
		{"store returns StorageError", server, []parReply{created}, &model.StorageError{Cause: saveErr}, 1, "save transaction"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			metadata, key := testClientCredentials(t)
			store := &recordingTransactionStore{saveErr: tt.saveErr}
			var parCalls int
			var form url.Values
			var proof string
			par := func(req *http.Request) (*http.Response, error) {
				if parCalls >= len(tt.par) {
					t.Fatal("unexpected extra PAR request")
				}
				reply := tt.par[parCalls]
				parCalls++
				if req.Method != http.MethodPost || store.saves != 0 {
					t.Fatalf("PAR method = %s, prior saves = %d", req.Method, store.saves)
				}
				form, proof = req.PostForm, req.Header.Get("DPoP")
				if reply.err != nil {
					return nil, reply.err
				}
				return dpopResponse(reply.status, reply.nonce, io.NopCloser(strings.NewReader(reply.body))), nil
			}
			client := newAuthorizationTestClient(t, tt.server, par, WithAuthorization(metadata, key, store))
			start := time.Now()
			redirect, err := client.StartAuthorization(t.Context(), handle, scope, sessionID)
			end := time.Now()
			if parCalls != len(tt.par) || store.saves != tt.wantSaves {
				t.Fatalf("PAR calls, saves = %d, %d; want %d, %d", parCalls, store.saves, len(tt.par), tt.wantSaves)
			}
			if tt.wantErr != "" {
				if redirect != "" || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("got URL %t, error %v; want no URL and error containing %q", redirect != "", err, tt.wantErr)
				}
				if len(tt.par) > 0 && tt.par[0].err != nil && (!errors.Is(err, transportErr) || strings.Contains(err.Error(), transportErr.Error())) {
					t.Error("expected a redacted transport error preserving the cause")
				}
				if tt.saveErr != nil {
					var storageErr *model.StorageError
					if !errors.As(err, &storageErr) || storageErr.Cause != saveErr || !errors.Is(err, tt.saveErr) {
						t.Errorf("expected one StorageError preserving the original cause: %v", err)
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// Check the entire URL against public inputs only. No transaction
			// secret may appear, even under another name or in a fragment.
			wantURL := "https://auth.example/authorize?client_id=" + url.QueryEscape(metadata.ClientID) +
				"&request_uri=" + url.QueryEscape("urn:ietf:params:oauth:request_uri:abc123")
			if redirect != wantURL {
				t.Fatal("redirect did not contain exactly the discovered endpoint, client_id and request_uri")
			}
			if form.Get("login_hint") != handle || form.Has("prompt") || form.Get("scope") != scope {
				t.Error("PAR did not use the requested handle and scope")
			}
			var claims model.ClientAssertionClaims
			verifyJWTClaims(t, form.Get("client_assertion"), &key.PublicKey, &claims)
			tx, err := store.Take(t.Context(), sessionID, form.Get("state"))
			if err != nil {
				t.Fatal(err)
			}
			if tx.AuthorizationContext.Identity.DID != did || tx.AuthorizationContext.AuthorizationServer.Issuer != issuer ||
				tx.ClientID != metadata.ClientID || tx.ClientSigningKeyID != metadata.JWKS.Keys[0].Kid ||
				tx.RedirectURI != metadata.RedirectURIs[0] || tx.Scope != scope {
				t.Error("saved transaction does not match discovery and PAR")
			}
			digest := sha256.Sum256([]byte(tx.PKCE.Verifier))
			wantChallenge := base64.RawURLEncoding.EncodeToString(digest[:])
			if tx.PKCE.Verifier == "" || tx.PKCE.Challenge != wantChallenge ||
				form.Get("code_challenge") != wantChallenge || form.Get("code_challenge_method") != "S256" {
				t.Error("saved PKCE verifier does not match the S256 challenge sent in PAR")
			}
			const lifetime = 10 * time.Minute
			if tx.ExpiresAt.Before(start.Add(lifetime)) || tx.ExpiresAt.After(end.Add(lifetime)) {
				t.Error("pending login must retain its ten-minute deadline independently of PAR expires_in")
			}
			claimsDPoP := verifyDPoPProof(t, proof, &tx.DPoPKey().PublicKey)
			if parCalls == 2 && claimsDPoP.Nonce != challenge.nonce {
				t.Error("PAR retry did not use the challenge nonce")
			}
			if nonce, err := tx.DPoPNonces().Get("https://auth.example/token"); err != nil || nonce != "latest" {
				t.Errorf("saved DPoP nonce = (%q, %v), want latest", nonce, err)
			}
		})
	}
}

func TestStartAuthorizationPARDeadline(t *testing.T) {
	const (
		parLatency  = time.Second
		parLifetime = 5 * time.Second
	)
	for _, tt := range []struct {
		name          string
		bodyDelay     time.Duration
		ackDelay      time.Duration
		callerTimeout time.Duration
		wantURL       bool
	}{
		{"before expiry", 0, 4 * time.Second, time.Minute, true},
		{"at expiry", 0, 5 * time.Second, time.Minute, false},
		{"after expiry", 0, 7 * time.Second, time.Minute, false},
		{"slow PAR body", 3 * time.Second, 3 * time.Second, time.Minute, false},
		{"expired before Save", 5 * time.Second, 0, time.Minute, false},
		{"earlier caller deadline", 0, time.Second, 2 * time.Second, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				metadata, key := testClientCredentials(t)
				store := &recordingTransactionStore{ackDelay: tt.ackDelay}
				server := authorizationServerMetadataJSON("https://issuer.example")
				var state string
				par := func(req *http.Request) (*http.Response, error) {
					state = req.PostForm.Get("state")
					time.Sleep(parLatency)
					const body = `{"request_uri":"urn:example:short","expires_in":5}`
					reader, writer := io.Pipe()
					time.AfterFunc(tt.bodyDelay, func() {
						defer writer.Close()
						if _, err := io.WriteString(writer, body); err != nil {
							t.Error(err)
						}
					})
					return dpopResponse(http.StatusCreated, "latest", reader), nil
				}
				client := newAuthorizationTestClient(t, server, par, WithAuthorization(metadata, key, store))
				start := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), tt.callerTimeout)
				defer cancel()
				redirect, err := client.StartAuthorization(ctx, "alice.example.com", "atproto", "browser")
				if tt.wantURL {
					if err != nil || redirect == "" {
						t.Fatalf("expected a usable redirect, got error %v", err)
					}
				} else if redirect != "" || !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("got URL %t, error %v; want no URL and deadline exceeded", redirect != "", err)
				}
				if tt.bodyDelay >= parLifetime {
					if store.saves != 0 {
						t.Error("attempted to persist an already-expired request URI")
					}
					return
				}
				wantDeadline := start.Add(min(tt.callerTimeout, parLatency+parLifetime))
				if !store.saveDeadline.Equal(wantDeadline) {
					t.Fatalf("Save deadline = %v, want %v", store.saveDeadline, wantDeadline)
				}
				tx, err := store.Take(t.Context(), "browser", state)
				if err != nil || !tx.ExpiresAt.Equal(start.Add(10*time.Minute)) {
					t.Fatalf("persistence deadline changed the ten-minute callback lifetime: %v", err)
				}
			})
		})
	}
}

func TestStartSignup(t *testing.T) {
	const issuer = "https://issuer.example"
	metadata, key := testClientCredentials(t)
	store := &recordingTransactionStore{}
	var attempts int
	var state string
	par := func(req *http.Request) (*http.Response, error) {
		attempts++
		form := req.PostForm
		if form.Get("prompt") != "create" || form.Has("login_hint") || form.Get("scope") != "atproto" ||
			form.Get("state") == "" || form.Get("code_challenge_method") != "S256" || form.Get("code_challenge") == "" {
			t.Fatal("invalid signup PAR")
		}
		var claims model.ClientAssertionClaims
		verifyJWTClaims(t, form.Get("client_assertion"), &key.PublicKey, &claims)
		if claims.Audience != issuer || req.Header.Get("DPoP") == "" {
			t.Fatal("missing proof or wrong assertion audience")
		}
		if attempts == 1 {
			state = form.Get("state")
			return dpopResponse(http.StatusBadRequest, "challenge", io.NopCloser(strings.NewReader(dpopChallenge))), nil
		}
		if state != form.Get("state") {
			t.Fatal("signup state changed during nonce retry")
		}
		return dpopResponse(http.StatusCreated, "latest", io.NopCloser(strings.NewReader(parResponseJSON))), nil
	}
	client := newAuthorizationTestClient(t, signupServerMetadataJSON(issuer), par, WithAuthorization(metadata, key, store))
	redirect, err := client.StartSignup(t.Context(), "https://pds.example", "atproto", "browser")
	if err != nil || attempts != 2 || store.saves != 1 {
		t.Fatalf("signup returned %v after %d PAR calls and %d saves", err, attempts, store.saves)
	}
	if redirect != "https://auth.example/authorize?client_id="+url.QueryEscape(metadata.ClientID)+
		"&request_uri="+url.QueryEscape("urn:ietf:params:oauth:request_uri:abc123") {
		t.Fatal("expected only client_id and request_uri on the redirect")
	}
	tx, err := store.Take(t.Context(), "browser", state)
	if err != nil {
		t.Fatal(err)
	}
	if tx.Flow != model.FlowSignUp || tx.AuthorizationContext.Identity != (model.Identity{}) ||
		tx.AuthorizationContext.AuthorizationServer.Issuer != issuer {
		t.Fatal("signup should bind only the issuer before authorization")
	}
}

func TestUnsupportedSignupStopsBeforePAR(t *testing.T) {
	metadata, key := testClientCredentials(t)
	store := &recordingTransactionStore{}
	client := newAuthorizationTestClient(t, authorizationServerMetadataJSON("https://issuer.example"),
		func(*http.Request) (*http.Response, error) {
			t.Fatal("unexpected PAR")
			return nil, nil
		}, WithAuthorization(metadata, key, store))
	redirect, err := client.StartSignup(t.Context(), "https://pds.example", "atproto", "browser")
	if redirect != "" || !errors.Is(err, model.ErrSignupUnsupported) || store.saves != 0 {
		t.Fatalf("unsupported signup returned %v and saved %d transactions", err, store.saves)
	}
}
