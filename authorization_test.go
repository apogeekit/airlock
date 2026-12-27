package airlock_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/apogeekit/airlock"
)

// Consumer code defines the interface it needs.
type recordReader interface {
	Query(context.Context, string, string, url.Values) (json.RawMessage, error)
}

var _ recordReader = (*airlock.Client)(nil)

func TestSignupClientsValidateBeforeDiscovery(t *testing.T) {
	config := configForTest(t)
	full, err := airlock.New(config)
	if err != nil {
		t.Fatal(err)
	}
	basic, err := airlock.NewSignIn(config)
	if err != nil {
		t.Fatal(err)
	}
	type signupClient interface {
		StartSignup(context.Context, string, string) (string, error)
		CompleteAuthorization(context.Context, airlock.Callback) (*airlock.LoginResult, error)
	}
	for _, c := range []signupClient{full, basic} {
		if redirect, err := c.StartSignup(t.Context(), "https://host.example", " "); err == nil || redirect != "" {
			t.Fatal("started signup without a browser binding")
		}
		if redirect, err := c.StartSignup(t.Context(), "alice.example.com", "browser"); err == nil || redirect != "" || errors.Is(err, airlock.ErrSignupUnsupported) {
			t.Fatal("expected an invalid origin error for a handle")
		}
	}
}

func TestHandlerValuesOmitCredentials(t *testing.T) {
	const secret = "private-browser-reference"
	login := airlock.LoginResult{SessionID: secret, Account: airlock.Account{DID: "did:web:alice.example.com"}}
	callback := airlock.Callback{BrowserID: secret, RawQuery: "code=" + secret}
	for _, v := range []any{login, &login, callback, &callback} {
		var logs bytes.Buffer
		slog.New(slog.NewJSONHandler(&logs, nil)).Info("test", "value", v)
		slog.New(slog.NewTextHandler(&logs, nil)).Info("test", "value", v)
		fmt.Fprintf(&logs, "%v %+v %#v %s %q %x", v, v, v, v, v, v)
		if err := json.NewEncoder(&logs).Encode(v); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(logs.String(), secret) || strings.Contains(logs.String(), fmt.Sprintf("%x", secret)) {
			t.Error("credential in logs or JSON")
		}
	}
}

func TestClientRejectsMissingLogins(t *testing.T) {
	c, err := airlock.New(configForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if _, err := c.StartAuthorization(ctx, "alice.example.com", ""); err == nil {
		t.Fatal("started an unbound login")
	}
	callback := airlock.Callback{BrowserID: "pending", RawQuery: "state=s&code=c&iss=https%3A%2F%2Fissuer.example"}
	if got, err := c.CompleteAuthorization(ctx, callback); got != nil || !errors.Is(err, airlock.ErrLoginNotFound) {
		t.Errorf("missing callback transaction returned %v, %v", got, err)
	}
	if got, err := c.GetSession(ctx, "pending"); got != nil || !errors.Is(err, airlock.ErrReauthenticationRequired) {
		t.Errorf("GetSession returned %v, %v", got, err)
	}
	if err := c.DeleteSession(ctx, "missing"); !errors.Is(err, airlock.ErrReauthenticationRequired) {
		t.Errorf("DeleteSession returned %v", err)
	}
	if _, err := c.Query(ctx, "missing", "com.atproto.server.getSession", nil); !errors.Is(err, airlock.ErrReauthenticationRequired) {
		t.Errorf("Query returned %v", err)
	}
	var rpcErr *airlock.XRPCError
	if _, err := c.Procedure(ctx, "missing", "bad", nil); !errors.As(err, &rpcErr) || rpcErr.StatusCode != 0 {
		t.Errorf("bad NSID returned %v", err)
	}
}
