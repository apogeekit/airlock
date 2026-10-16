package atproto

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/auth/oauth"
	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/google/uuid"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type failingStore struct{ oauth.ClientAuthStore }

func (s failingStore) SaveAuthRequestInfo(context.Context, oauth.AuthRequestData) error {
	return &StorageError{Cause: errors.New("database unavailable")}
}

func testClient(t *testing.T, store oauth.ClientAuthStore, subject, token string) (*OAuthClient, *url.Values) {
	t.Helper()
	client, err := NewOAuthClient("https://backend.example", func(uuid.UUID) oauth.ClientAuthStore { return store })
	if err != nil {
		t.Fatal(err)
	}
	dir := identity.NewMockDirectory()
	dir.Insert(identity.Identity{
		DID: "did:plc:abc", Handle: "alice.example",
		Services: map[string]identity.ServiceEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", URL: "https://pds.example"}},
	})
	client.app.Dir = dir
	var par url.Values
	httpClient := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		var body any
		switch r.URL.String() {
		case "https://pds.example/.well-known/oauth-protected-resource":
			body = oauth.ProtectedResourceMetadata{AuthorizationServers: []string{"https://auth.example"}}
		case "https://auth.example/.well-known/oauth-authorization-server":
			body = oauth.AuthServerMetadata{
				Issuer: "https://auth.example", AuthorizationEndpoint: "https://auth.example/authorize",
				TokenEndpoint: "https://auth.example/token", PushedAuthorizationRequestEndpoint: "https://auth.example/par",
				ResponseTypesSupported: []string{"code"}, GrantTypesSupported: []string{"authorization_code", "refresh_token"},
				CodeChallengeMethodsSupported: []string{"S256"}, TokenEndpointAuthMethodsSupoorted: []string{"none", "private_key_jwt"},
				TokenEndpointAuthSigningAlgValuesSupported: []string{"ES256"},
				ScopesSupported: []string{"atproto"}, AuthorizationReponseISSParameterSupported: true,
				RequirePushedAuthorizationRequests: true, DPoPSigningAlgValuesSupported: []string{"ES256"}, ClientIDMetadataDocumentSupported: true,
			}
		case "https://auth.example/par":
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			par = r.PostForm
			if r.Header.Get("DPoP") == "" || par.Get("code_challenge_method") != "S256" || par.Get("login_hint") != "alice.example" {
				t.Fatalf("invalid PAR: %v", par)
			}
			body = oauth.PushedAuthResponse{RequestURI: "urn:request:abc", ExpiresIn: 600}
		case "https://auth.example/token":
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if r.Form.Get("code_verifier") == "" || r.Form.Get("code") != "auth-code" || r.Header.Get("DPoP") == "" {
				t.Fatal("missing PKCE verifier, code, or DPoP")
			}
			body = oauth.TokenResponse{Subject: subject, Scope: "atproto", AccessToken: token, RefreshToken: "refresh"}
		default:
			t.Fatalf("unexpected request: %s", r.URL)
		}
		data, _ := json.Marshal(body)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(data)))}, nil
	})}
	client.app.Client = httpClient
	client.app.Resolver.Client = httpClient
	return client, &par
}

func TestOAuthFlow(t *testing.T) {
	ctx := context.Background()
	store := oauth.NewMemStore()
	client, par := testClient(t, store, "did:plc:abc", "access")
	id := uuid.New()
	redirect, err := client.Login(ctx, id, "Alice.Example")
	if err != nil || !strings.HasPrefix(redirect, "https://auth.example/authorize?") {
		t.Fatalf("login: %q %v", redirect, err)
	}
	state := par.Get("state")
	pending, err := store.GetAuthRequestInfo(ctx, state)
	if err != nil || pending.AccountDID == nil || *pending.AccountDID != "did:plc:abc" || pending.DPoPPrivateKeyMultibase == "" {
		t.Fatalf("missing pending identity or key: %+v %v", pending, err)
	}
	params := url.Values{"state": {state}, "iss": {"https://auth.example"}, "code": {"auth-code"}}
	did, err := client.Callback(ctx, id, params)
	if err != nil || did != "did:plc:abc" {
		t.Fatalf("callback: %q %v", did, err)
	}
	session, err := store.GetSession(ctx, syntax.DID(did), state)
	if err != nil || session.RefreshToken != "refresh" || session.HostURL != "https://pds.example" {
		t.Fatalf("session not persisted: %+v %v", session, err)
	}
	if _, err := client.Callback(ctx, id, params); err == nil {
		t.Fatal("replayed callback succeeded")
	}
}

func TestLoginDoesNotRedirectAfterPersistenceFailure(t *testing.T) {
	client, _ := testClient(t, failingStore{oauth.NewMemStore()}, "did:plc:abc", "access")
	redirect, err := client.Login(context.Background(), uuid.New(), "alice.example")
	var storage *StorageError
	if redirect != "" || !errors.As(err, &storage) {
		t.Fatalf("got redirect %q, error %v", redirect, err)
	}
}

func TestCallbackRejections(t *testing.T) {
	for _, failure := range []string{"state", "issuer", "subject", "denied", "empty token"} {
		t.Run(failure, func(t *testing.T) {
			store := oauth.NewMemStore()
			subject, token := "did:plc:abc", "access"
			if failure == "subject" {
				subject = "did:plc:other"
			}
			if failure == "empty token" {
				token = ""
			}
			client, par := testClient(t, store, subject, token)
			id := uuid.New()
			if _, err := client.Login(context.Background(), id, "alice.example"); err != nil {
				t.Fatal(err)
			}
			state := par.Get("state")
			params := url.Values{"state": {state}, "iss": {"https://auth.example"}, "code": {"auth-code"}}
			switch failure {
			case "state":
				params.Set("state", "unknown")
			case "issuer":
				params.Set("iss", "https://other.example")
			case "denied":
				params.Set("error", "access_denied")
			}
			if _, err := client.Callback(context.Background(), id, params); err == nil {
				t.Fatal("invalid callback accepted")
			}
			if _, err := store.GetSession(context.Background(), "did:plc:abc", state); err == nil {
				t.Fatal("invalid session saved")
			}
		})
	}
}

func TestConfigurationAndHandleValidation(t *testing.T) {
	for _, base := range []string{"", "http://backend.example", "https://backend.example/path", "https://backend.example?x=1", "https://user@backend.example"} {
		if _, err := NewOAuthClient(base, nil); err == nil {
			t.Errorf("accepted base %q", base)
		}
	}
	for _, base := range []string{"https://backend.example/", "http://127.0.0.1:3000"} {
		client, err := NewOAuthClient(base, nil)
		if err != nil {
			t.Fatal(err)
		}
		metadata := client.ClientMetadata()
		if err := metadata.Validate(metadata.ClientID); err != nil {
			t.Fatal(err)
		}
		for _, handle := range []string{"", "not-a-handle", "https://pds.example", "did:plc:abc"} {
			if _, err := client.Login(context.Background(), uuid.New(), handle); !errors.Is(err, ErrInvalidHandle) {
				t.Fatalf("handle %q: %v", handle, err)
			}
		}
	}
}
