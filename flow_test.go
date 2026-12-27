package airlock

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apogeekit/airlock/internal/httpclient"
	"github.com/apogeekit/airlock/storage"
)

// Only HTTP and DNS are simulated. The public methods use the actual
// discovery, authorization, session and XRPC implementations.
type testProvider struct {
	t                      *testing.T
	state, scope           string
	proofHeader, challenge string
	exchanges, refreshes   int
	standalone             bool
}

func (p *testProvider) accountPDS() string {
	if p.standalone {
		return "https://auth.example"
	}
	return "https://pds.example"
}

func (p *testProvider) LookupTXT(_ context.Context, name string) ([]string, error) {
	host := strings.TrimSuffix(strings.TrimPrefix(name, "_atproto."), ".")
	return []string{"did=did:web:" + host}, nil
}

func (p *testProvider) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		defer r.Body.Close()
	}
	resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("DPoP-Nonce", "next-nonce")
	var body string
	switch r.URL.String() {
	case "https://alice.example.com/.well-known/atproto-did", "https://alice.test/.well-known/atproto-did":
		body = "did:web:" + r.URL.Host
	case "https://alice.example.com/.well-known/did.json", "https://alice.test/.well-known/did.json":
		body = `{"id":"did:web:alice.example.com","alsoKnownAs":["at://alice.example.com"],
			"service":[{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"https://pds.example"}]}`
		body = strings.ReplaceAll(body, "alice.example.com", r.URL.Host)
		body = strings.Replace(body, "https://pds.example", p.accountPDS(), 1)
	case p.accountPDS() + "/.well-known/oauth-protected-resource":
		body = `{"resource":"` + p.accountPDS() + `","authorization_servers":["https://auth.example"]}`
	case "https://auth.example/.well-known/oauth-protected-resource":
		// A shared entryway has no resource metadata of its own.
		resp.StatusCode = http.StatusNotFound
	case "https://auth.example/.well-known/oauth-authorization-server":
		body = `{
			"issuer":"https://auth.example","authorization_endpoint":"https://auth.example/authorize",
			"prompt_values_supported":["login","create"],
			"token_endpoint":"https://auth.example/token","pushed_authorization_request_endpoint":"https://auth.example/par",
			"scopes_supported":["atproto","transition:generic"],"response_types_supported":["code"],
			"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],
			"token_endpoint_auth_methods_supported":["none","private_key_jwt"],
			"token_endpoint_auth_signing_alg_values_supported":["ES256"],"dpop_signing_alg_values_supported":["ES256"],
			"authorization_response_iss_parameter_supported":true,"require_pushed_authorization_requests":true,
			"client_id_metadata_document_supported":true}`
	case "https://auth.example/par":
		if err := r.ParseForm(); err != nil {
			p.t.Fatal(err)
		}
		p.state, p.scope = r.PostForm.Get("state"), r.PostForm.Get("scope")
		p.proofHeader, _, _ = strings.Cut(r.Header.Get("DPoP"), ".")
		p.challenge = r.PostForm.Get("code_challenge")
		resp.StatusCode = http.StatusCreated
		body = `{"request_uri":"urn:example:par","expires_in":90}`
	case "https://auth.example/token":
		if r.PostFormValue("grant_type") == "refresh_token" {
			p.refreshes++
			header, _, _ := strings.Cut(r.Header.Get("DPoP"), ".")
			if header != p.proofHeader || r.PostFormValue("refresh_token") != "refresh-secret" {
				p.t.Fatal("refresh lost the DPoP key or refresh token")
			}
			body = `{"token_type":"DPoP","access_token":"rotated","refresh_token":"rotated-refresh",
				"expires_in":3600,"scope":"atproto","sub":"did:web:alice.example.com"}`
			break
		}
		p.exchanges++
		verifier := r.PostFormValue("code_verifier")
		digest := sha256.Sum256([]byte(verifier))
		proof := strings.Split(r.Header.Get("DPoP"), ".")
		if len(proof) != 3 || proof[0] != p.proofHeader || verifier == "" ||
			base64.RawURLEncoding.EncodeToString(digest[:]) != p.challenge {
			p.t.Fatal("token request lost the original DPoP or PKCE key")
		}
		payload, err := base64.RawURLEncoding.DecodeString(proof[1])
		var claims struct{ Nonce string }
		if err != nil || json.Unmarshal(payload, &claims) != nil || claims.Nonce != "next-nonce" {
			p.t.Fatal("token request lost the nonce received during PAR")
		}
		body = `{"token_type":"DPoP","access_token":"access-secret","refresh_token":"refresh-secret",
			"expires_in":3600,"scope":"atproto","sub":"did:web:alice.example.com"}`
	case p.accountPDS() + "/xrpc/com.atproto.server.getSession":
		want := "DPoP access-secret"
		if p.refreshes > 0 {
			want = "DPoP rotated"
		}
		if r.Header.Get("Authorization") != want || r.Header.Get("DPoP") == "" {
			p.t.Fatal("XRPC request did not use the persisted credentials")
		}
		body = `{"did":"did:web:alice.example.com"}`
	default:
		p.t.Fatal("unexpected request")
	}
	resp.Body = io.NopCloser(strings.NewReader(body))
	return resp, nil
}

func (p *testProvider) signup(c *Client) Callback {
	p.t.Helper()
	redirect, err := c.StartSignup(p.t.Context(), "https://auth.example", "browser")
	if err != nil || !strings.HasPrefix(redirect, "https://auth.example/authorize?") || p.state == "" {
		p.t.Fatalf("could not start signup: %v", err)
	}
	q := url.Values{"iss": {"https://auth.example"}, "state": {p.state}, "code": {"code-value"}}
	return Callback{BrowserID: "browser", RawQuery: q.Encode()}
}

func TestSignupSessionAndRefresh(t *testing.T) {
	for _, tc := range []struct {
		name       string
		standalone bool
	}{
		{"standalone PDS", true},
		{"shared entryway", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				p := &testProvider{t: t, standalone: tc.standalone}
				c := p.client(testConfig(t))
				login, err := c.CompleteAuthorization(ctx, p.signup(c))
				if err != nil {
					t.Fatal(err)
				}
				want := Account{DID: "did:web:alice.example.com", Handle: "alice.example.com", PDS: p.accountPDS(), Scope: "atproto"}
				if login.Account != want || login.SessionID == "" {
					t.Fatal("signup returned an unverified account or empty session")
				}
				for i := range 2 {
					if i == 1 {
						time.Sleep(time.Hour)
					}
					if _, err := c.Query(ctx, login.SessionID, "com.atproto.server.getSession", nil); err != nil {
						t.Fatal(err)
					}
					if p.exchanges != 1 || p.refreshes != i {
						t.Fatalf("got %d exchanges and %d refreshes", p.exchanges, p.refreshes)
					}
				}
				if account, err := c.GetSession(ctx, login.SessionID); err != nil || *account != want {
					t.Fatalf("verified account changed on refresh: %v", err)
				}
			})
		})
	}
}

func (p *testProvider) client(config Config) *Client {
	p.t.Helper()
	c, err := newOAuthClient(config, httpclient.NewHttpClient(p), p)
	if err != nil {
		p.t.Fatal(err)
	}
	return &Client{c}
}

func (p *testProvider) start(c *Client) Callback {
	p.t.Helper()
	redirect, err := c.StartAuthorization(p.t.Context(), "Alice.Example.com", "browser")
	if err != nil || !strings.HasPrefix(redirect, "https://auth.example/authorize?") || p.state == "" {
		p.t.Fatalf("could not start login: %v", err)
	}
	q := url.Values{"iss": {"https://auth.example"}, "state": {p.state}, "code": {"code-value"}}
	return Callback{BrowserID: "browser", RawQuery: q.Encode()}
}

func testConfig(t *testing.T) Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Config{SigningKey: key, BaseURL: "https://app.example.com", Stores: MemoryStores()}
}

func TestCompleteAndUseSession(t *testing.T) {
	p := &testProvider{t: t}
	cfg := testConfig(t)
	cfg.Scope = "atproto transition:generic"
	c := p.client(cfg)
	ctx := t.Context()
	callback := p.start(c)
	if p.scope != cfg.Scope {
		t.Fatal("wrong requested scope")
	}
	// Simulate a caller reusing its own key struct after construction.
	cfg.SigningKey.X.SetInt64(0)
	login, err := c.CompleteAuthorization(ctx, callback)
	if err != nil {
		t.Fatal(err)
	}
	want := Account{DID: "did:web:alice.example.com", Handle: "alice.example.com", PDS: "https://pds.example", Scope: "atproto"}
	if login.Account != want || login.SessionID == "" || login.SessionID == callback.BrowserID {
		t.Fatal("login did not return the granted scope, verified identity and a fresh ID")
	}
	if _, err := cfg.Stores.Sessions.Get(ctx, callback.BrowserID); !errors.Is(err, storage.ErrSessionNotFound) {
		t.Fatal("browser ID authenticates the user")
	}
	login.Account.DID = "changed"
	account, err := c.GetSession(ctx, login.SessionID)
	if err != nil || *account != want {
		t.Fatalf("account snapshot changed: %v", err)
	}
	if _, err := c.Query(ctx, login.SessionID, "com.atproto.server.getSession", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteSession(ctx, login.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetSession(ctx, login.SessionID); !errors.Is(err, ErrReauthenticationRequired) {
		t.Fatal("deleted session still available")
	}
}

type failingSessions struct{ storage.MemorySessionStore }

func (*failingSessions) Save(context.Context, string, *storage.Session) error {
	return errors.New("private database detail")
}

func TestFailedSaveDoesNotIssueSessionOrPermitReplay(t *testing.T) {
	cfg := testConfig(t)
	cfg.Stores.Sessions = &failingSessions{}
	p := &testProvider{t: t}
	c := p.client(cfg)
	callback := p.start(c)
	login, err := c.CompleteAuthorization(t.Context(), callback)
	var failure *StorageError
	if login != nil || !errors.As(err, &failure) || strings.Contains(err.Error(), "private") {
		t.Fatalf("failed save returned %v, %v", login, err)
	}
	if _, err := c.CompleteAuthorization(t.Context(), callback); !errors.Is(err, ErrLoginNotFound) || p.exchanges != 1 {
		t.Fatal("callback was reusable after a failed save")
	}
}

func TestCallbackCannotCrossClientIDs(t *testing.T) {
	p := &testProvider{t: t}
	cfg := testConfig(t)
	callback := p.start(p.client(cfg))
	cfg.BaseURL = "https://another.example.com"
	if login, err := p.client(cfg).CompleteAuthorization(t.Context(), callback); login != nil || !errors.Is(err, ErrLoginNotFound) || p.exchanges != 0 {
		t.Fatal("different client redeemed the pending login")
	}
}

func TestTestHandlesRequireClientOptIn(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	p := &testProvider{t: t}
	cfg := testConfig(t)
	strict := p.client(cfg)
	cfg.AllowTestHandles = true
	optIn := p.client(cfg)
	if _, err := optIn.StartAuthorization(t.Context(), "alice.test", "browser"); err != nil {
		t.Fatal(err)
	}
	if _, err := strict.StartAuthorization(t.Context(), "alice.test", "browser"); err == nil || !strings.Contains(err.Error(), "reserved TLD") {
		t.Fatal("test TLD override leaked to another client")
	}
}
