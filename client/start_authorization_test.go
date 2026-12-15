package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/apogeekit/airlock/httpclient"
	"github.com/apogeekit/airlock/model"
	"github.com/apogeekit/airlock/storage"
)

type recordingTransactionStore struct {
	storage.MemoryTransactionStore
	saves   int
	saveErr error
}

func (s *recordingTransactionStore) Save(ctx context.Context, sessionID string, transaction *model.AuthorizationTransaction) error {
	s.saves++
	if s.saveErr != nil {
		return s.saveErr
	}
	return s.MemoryTransactionStore.Save(ctx, sessionID, transaction)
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
	discoveryOnly, err := NewATProtoOAuthClient(httpClient, resolver)
	if err != nil {
		t.Fatal(err)
	}
	metadata, key := testClientCredentials(t)
	store := &recordingTransactionStore{}
	client, err := NewATProtoOAuthClient(httpClient, resolver, WithAuthorization(metadata, key, store))
	if err != nil {
		t.Fatal(err)
	}
	const handle = "alice.example.com"
	for _, tt := range []struct {
		name      string
		client    ATProtoOAuthClient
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
	saveErr := errors.New("store unavailable")
	for _, tt := range []struct {
		name      string
		server    string
		parBody   string
		saveErr   error
		wantPAR   int
		wantSaves int
		wantErr   string
	}{
		{"success", server, parResponseJSON, nil, 1, 1, ""},
		{"discovery fails", `{}`, "", nil, 0, 0, "discover authorization"},
		{"PAR fails", server, `{}`, nil, 1, 0, "request_uri"},
		{"redirect conflicts", conflict, parResponseJSON, nil, 1, 0, "conflicting parameter"},
		{"persistence fails", server, parResponseJSON, saveErr, 1, 1, "save transaction"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			metadata, key := testClientCredentials(t)
			store := &recordingTransactionStore{saveErr: tt.saveErr}
			resolver := txtResolverFunc(func(_ context.Context, name string) ([]string, error) {
				if name != "_atproto.alice.example.com." {
					t.Fatalf("unexpected TXT lookup: %s", name)
				}
				return []string{"did=" + did}, nil
			})
			var parCalls int
			var form url.Values
			var proof string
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
				case issuer + "/.well-known/oauth-authorization-server":
					body = tt.server
				case "https://auth.example/par":
					defer req.Body.Close()
					parCalls++
					if req.Method != http.MethodPost || store.saves != 0 {
						t.Fatalf("PAR method = %s, prior saves = %d", req.Method, store.saves)
					}
					if err := req.ParseForm(); err != nil {
						t.Fatal(err)
					}
					form, proof = req.PostForm, req.Header.Get("DPoP")
					return dpopResponse(http.StatusCreated, "latest", io.NopCloser(strings.NewReader(tt.parBody))), nil
				default:
					t.Fatalf("unexpected request to %s", req.URL)
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			})
			client, err := NewATProtoOAuthClient(httpclient.NewHttpClient(transport), resolver, WithAuthorization(metadata, key, store))
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			redirect, err := client.StartAuthorization(t.Context(), handle, scope, sessionID)
			end := time.Now()
			if parCalls != tt.wantPAR || store.saves != tt.wantSaves {
				t.Fatalf("PAR calls, saves = %d, %d; want %d, %d", parCalls, store.saves, tt.wantPAR, tt.wantSaves)
			}
			if tt.wantErr != "" {
				if redirect != "" || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("got URL %t, error %v; want no URL and error containing %q", redirect != "", err, tt.wantErr)
				}
				var storageErr *model.StorageError
				if tt.saveErr != nil && (!errors.As(err, &storageErr) || !errors.Is(err, tt.saveErr)) {
					t.Errorf("lost persistence error: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			wantURL := "https://auth.example/authorize?client_id=" + url.QueryEscape(metadata.ClientID) +
				"&request_uri=" + url.QueryEscape("urn:ietf:params:oauth:request_uri:abc123")
			if redirect != wantURL {
				t.Fatal("redirect did not contain exactly the discovered endpoint, client_id and request_uri")
			}
			if form.Get("login_hint") != handle || form.Get("scope") != scope {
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
				tx.RedirectURI != metadata.RedirectURIs[0] || tx.Scope != scope ||
				tx.PKCE.Verifier == "" || tx.PKCE.Challenge != form.Get("code_challenge") {
				t.Error("saved transaction does not match discovery and PAR")
			}
			const lifetime = 10 * time.Minute
			if tx.ExpiresAt.Before(start.Add(lifetime)) || tx.ExpiresAt.After(end.Add(lifetime)) {
				t.Error("pending login must retain its ten-minute deadline independently of PAR expires_in")
			}
			verifyDPoPProof(t, proof, &tx.DPoPKey().PublicKey)
			if nonce, err := tx.DPoPNonces().Get("https://auth.example/token"); err != nil || nonce != "latest" {
				t.Errorf("saved DPoP nonce = (%q, %v), want latest", nonce, err)
			}
		})
	}
}
