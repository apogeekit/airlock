package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/apogeekit/airlock/internal/httpclient"
	"github.com/apogeekit/airlock/internal/model"
	"github.com/apogeekit/airlock/storage"
)

func TestSignupCallbackVerifiesIssuerAndIdentity(t *testing.T) {
	const (
		issuer = "https://issuer.example"
		did    = "did:web:alice.example.com"
		doc    = `{"id":"did:web:alice.example.com","alsoKnownAs":["at://Alice.Example.com"],
			"service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"https://account.example"}]}`
		resource = `{"resource":"https://account.example","authorization_servers":["https://issuer.example"]}`
	)
	for _, tt := range []struct {
		name                     string
		changeURL, replace, with string
		wantErr                  string
	}{
		{name: "verified"},
		{"callback issuer", "callback", issuer, "https://other.example", "issuer mismatch"},
		{"invalid subject", tokenEndpoint, did, "alice.example.com", "sub must be a DID"},
		{"unsupported subject", tokenEndpoint, did, "did:example:alice", "unsupported DID method"},
		{"DID mismatch", "did.json", did, "did:web:bob.example.com", "does not match expected DID"},
		{"no PDS", "did.json", "#atproto_pds", "#other", "no PDS"},
		{"insecure PDS", "did.json", "https:", "http:", "invalid PDS endpoint"},
		{"missing resource", "oauth-protected-resource", resource, "", "404"},
		{"wrong resource", "oauth-protected-resource", "account.example", "other.example", "does not match expected resource"},
		{"other issuer", "oauth-protected-resource", issuer, "https://other.example", "issuer mismatch"},
		{"issuer metadata mismatch", "oauth-authorization-server", issuer, "https://other.example", "does not match expected issuer"},
		{"invalid issuer metadata", "oauth-authorization-server", "S256", "plain", "code_challenge_methods_supported"},
		{"no claim", "did.json", "at://", "https://", "no valid claimed handle"},
		{"reserved handle", "did.json", "Alice.Example.com", "alice.test", "reserved TLD"},
		{"handle mismatch", "atproto-did", did, "did:web:bob.example.com", "does not resolve to the token subject"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tx := testTokenTransaction(t)
			tx.Flow = model.FlowSignUp
			tx.AuthorizationContext.Identity = model.Identity{}
			store := storage.NewMemoryTransactionStore()
			ctx := t.Context()
			if err := store.Save(ctx, "browser", tx); err != nil {
				t.Fatal(err)
			}
			requests := 0
			transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				requests++
				var body string
				switch r.URL.String() {
				case tokenEndpoint:
					r.Body.Close()
					body = tokenResponseJSON
				case "https://alice.example.com/.well-known/did.json":
					body = doc
				case "https://account.example/.well-known/oauth-protected-resource":
					body = resource
				case issuer + "/.well-known/oauth-authorization-server", "https://other.example/.well-known/oauth-authorization-server":
					body = authorizationServerMetadataJSON("https://" + r.URL.Host)
				case "https://alice.example.com/.well-known/atproto-did":
					body = did
				default:
					t.Fatalf("unexpected request to %s", r.URL)
				}
				if r.URL.String() != tokenEndpoint && (r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("DPoP") != "") {
					t.Fatal("identity discovery used credentials")
				}
				if tt.changeURL != "" && strings.HasSuffix(r.URL.String(), tt.changeURL) {
					body = strings.Replace(body, tt.replace, tt.with, 1)
				}
				if body == "" {
					return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
				}
				return dpopResponse(http.StatusOK, "next", io.NopCloser(strings.NewReader(body))), nil
			})
			resolver := txtResolverFunc(func(context.Context, string) ([]string, error) { return nil, nil })
			client := &Client{httpClient: httpclient.NewHttpClient(transport), resolver: resolver, transactionStore: store, signingKey: testDPoPKey(t)}
			query := url.Values{"state": {tx.State}, "code": {"code"}, "iss": {issuer}}
			if tt.changeURL == "callback" {
				query.Set("iss", tt.with)
			}
			got, err := client.CompleteAuthorization(ctx, query.Encode(), "browser")
			if tt.wantErr != "" {
				if got != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("session=%t, error=%v, want %q", got != nil, err, tt.wantErr)
				}
				if tt.changeURL == "callback" && requests != 0 {
					t.Fatal("redeemed code despite issuer mismatch")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				id := got.AuthorizationContext.Identity
				if requests != 5 || id.DID != did || id.Handle.String() != "alice.example.com" || id.PDS != "https://account.example" {
					t.Fatalf("unexpected identity %+v after %d requests", id, requests)
				}
			}
			if _, err := client.CompleteAuthorization(ctx, query.Encode(), "browser"); !errors.Is(err, model.ErrLoginNotFound) {
				t.Fatal("callback was reusable")
			}
		})
	}
}
