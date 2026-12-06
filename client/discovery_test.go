package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/apogeekit/airlock/httpclient"
)

func TestDiscover(t *testing.T) {
	const (
		handle = "alice.example.com"
		did    = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
		pds    = "https://pds.example.com"
		issuer = "https://auth.example"

		handleURL   = "https://" + handle + "/.well-known/atproto-did"
		didURL      = "https://plc.directory/" + did
		resourceURL = pds + "/.well-known/oauth-protected-resource"
		metadataURL = issuer + "/.well-known/oauth-authorization-server"
	)
	didDocument := func(alias string) string {
		return fmt.Sprintf(`{
			"id": %q,
			"alsoKnownAs": [%q],
			"service": [{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":%q}]
		}`, did, "at://"+alias, pds)
	}
	steps := []struct {
		endpoint    string
		contentType string
		body        string
	}{
		{handleURL, "text/plain", did},
		{didURL, "application/did+json", didDocument(handle)},
		{resourceURL, "application/json", fmt.Sprintf(`{"resource":%q,"authorization_servers":[%q]}`, pds, issuer)},
		{metadataURL, "application/json", authorizationServerMetadataJSON(issuer)},
	}

	for _, tt := range []struct {
		name        string
		badURL      string
		badResponse string
		wantErr     string
	}{
		{name: "success"},
		{
			name:        "identity does not confirm handle",
			badURL:      didURL,
			badResponse: didDocument("bob.example.com"),
			wantErr:     "does not match requested handle",
		},
		{
			name:        "protected resource does not name an issuer",
			badURL:      resourceURL,
			badResponse: fmt.Sprintf(`{"resource":%q,"authorization_servers":[]}`, pds),
			wantErr:     "expected exactly one authorization server",
		},
		{
			name:        "issuer mismatch",
			badURL:      metadataURL,
			badResponse: authorizationServerMetadataJSON("https://other.example"),
			wantErr:     "does not match expected issuer",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			remaining := steps
			resolver := txtResolverFunc(func(_ context.Context, name string) ([]string, error) {
				if want := "_atproto." + handle + "."; name != want {
					t.Fatalf("TXT lookup = %q, want %q", name, want)
				}
				return []string{"did=" + did}, nil
			})
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if len(remaining) == 0 {
					t.Fatalf("unexpected additional request: %s", req.URL)
				}
				step := remaining[0]
				remaining = remaining[1:]
				if endpoint := req.URL.String(); endpoint != step.endpoint {
					t.Fatalf("requested %s, want %s", endpoint, step.endpoint)
				}
				if step.endpoint == tt.badURL {
					step.body = tt.badResponse
					remaining = nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {step.contentType}},
					Body:       io.NopCloser(strings.NewReader(step.body)),
				}, nil
			})
			client, err := NewATProtoOAuthClient(httpclient.NewHttpClient(transport), resolver)
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.Discover(t.Context(), "Alice.Example.COM")
			if len(remaining) != 0 {
				t.Errorf("missing request to %s", remaining[0].endpoint)
			}
			if tt.wantErr != "" {
				if got != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Discover() = (%+v, %v), want nil result and %q error", got, err, tt.wantErr)
				}
				return
			}
			if err != nil || got == nil {
				t.Fatalf("Discover() = (%+v, %v), want an authorization context", got, err)
			}
			if got.Identity.Handle.String() != handle || got.Identity.DID != did || got.Identity.PDS != pds {
				t.Errorf("unexpected identity: %+v", got.Identity)
			}
			if got.AuthorizationServer.Issuer != issuer || got.AuthorizationServer.AuthorizationEndpoint != issuer+"/authorize" {
				t.Errorf("unexpected authorization server: %+v", got.AuthorizationServer)
			}
		})
	}
}

func TestDiscoverCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected request to %s", req.URL)
		return nil, nil
	}))
	if got, err := client.Discover(ctx, "alice.example.com"); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("Discover() = (%+v, %v), want nil result and context.Canceled", got, err)
	}
}
