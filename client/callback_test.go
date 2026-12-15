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

	"github.com/apogeekit/airlock/model"
	"github.com/apogeekit/airlock/storage"
)

func TestConsumeAuthorizationCallback(t *testing.T) {
	const issuer = "https://issuer.example"
	ctx := t.Context()
	metadata, key := testClientCredentials(t)
	store := storage.NewMemoryTransactionStore()
	var state string
	par := func(req *http.Request) (*http.Response, error) {
		state = req.PostForm.Get("state")
		return dpopResponse(http.StatusCreated, "latest", io.NopCloser(strings.NewReader(parResponseJSON))), nil
	}
	client := newAuthorizationTestClient(t, authorizationServerMetadataJSON(issuer), par,
		WithAuthorization(metadata, key, store)).(*atProtoOAuthClient)
	if _, err := client.StartAuthorization(ctx, "alice.example.com", "atproto", "browser"); err != nil {
		t.Fatal(err)
	}
	callback, err := model.ParseAuthorizationCallback(url.Values{
		"state": {state}, "iss": {issuer}, "code": {"sensitive-code"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}

	// Canceled attempts and other browsers must leave the owner's login intact.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := client.consumeAuthorizationCallback(canceled, callback, "browser"); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: got transaction %t, error %v", got != nil, err)
	}
	if got, err := client.consumeAuthorizationCallback(ctx, callback, "other"); got != nil || !errors.Is(err, model.ErrLoginNotFound) {
		t.Fatalf("wrong session: got transaction %t, error %v", got != nil, err)
	}
	got, err := client.consumeAuthorizationCallback(ctx, callback, "browser")
	if err != nil || got == nil || got.State != state || got.AuthorizationContext.AuthorizationServer.Issuer != issuer ||
		got.PKCE.Verifier == "" || got.DPoPKey() == nil {
		t.Fatalf("expected the pending authorization transaction, got error %v", err)
	}
	if got, err := client.consumeAuthorizationCallback(ctx, callback, "browser"); got != nil || !errors.Is(err, model.ErrLoginNotFound) {
		t.Fatalf("replay: got transaction %t, error %v", got != nil, err)
	}
}

func TestConsumeAuthorizationCallbackInvalidInput(t *testing.T) {
	ctx := t.Context()
	tx := testPARTransaction(t)
	client := &atProtoOAuthClient{transactionStore: storage.NewMemoryTransactionStore()}
	if err := client.transactionStore.Save(ctx, "browser", tx); err != nil {
		t.Fatal(err)
	}
	callback := &model.AuthorizationCallback{State: tx.State, Issuer: tx.AuthorizationContext.AuthorizationServer.Issuer, Code: "code"}
	incomplete := *callback
	incomplete.Code = ""
	for _, tt := range []struct {
		name      string
		client    *atProtoOAuthClient
		callback  *model.AuthorizationCallback
		sessionID string
	}{
		{"unconfigured", &atProtoOAuthClient{}, callback, "browser"},
		{"blank session", client, callback, " \t"},
		{"nil callback", client, nil, "browser"},
		{"missing outcome", client, &incomplete, "browser"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := tt.client.consumeAuthorizationCallback(ctx, tt.callback, tt.sessionID); got != nil || err == nil {
				t.Fatalf("got transaction %t, error %v; want only an error", got != nil, err)
			}
		})
	}
	if _, err := client.transactionStore.Take(ctx, "browser", tx.State); err != nil {
		t.Fatalf("invalid input consumed the login: %v", err)
	}
}

func TestConsumeAuthorizationCallbackErrors(t *testing.T) {
	for _, tt := range []struct {
		name      string
		issuer    string
		outcome   string
		wantOAuth string
	}{
		{"denied", "https://issuer.example", "error=access_denied&error_description=sensitive-description", "access_denied"},
		{"extension error", "https://issuer.example", "error=sensitive-error", "sensitive-error"},
		{"issuer differs in case", "https://ISSUER.example", "code=sensitive-code", ""},
		{"wrong issuer on denial", "https://other.example", "error=access_denied", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			client := &atProtoOAuthClient{transactionStore: storage.NewMemoryTransactionStore()}
			tx := testPARTransaction(t)
			if err := client.transactionStore.Save(ctx, "browser", tx); err != nil {
				t.Fatal(err)
			}
			query := tt.outcome + "&state=" + url.QueryEscape(tx.State) + "&iss=" + url.QueryEscape(tt.issuer)
			callback, err := model.ParseAuthorizationCallback(query)
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.consumeAuthorizationCallback(ctx, callback, "browser")
			if got != nil || err == nil {
				t.Fatalf("got transaction %t, error %v; want only an error", got != nil, err)
			}
			var oauthErr *model.AuthorizationError
			if tt.wantOAuth != "" {
				if !errors.As(err, &oauthErr) || oauthErr.Code != tt.wantOAuth {
					t.Fatalf("expected OAuth error %q, got %v", tt.wantOAuth, err)
				}
			} else if errors.As(err, &oauthErr) || !strings.Contains(err.Error(), "issuer") {
				t.Fatalf("expected issuer mismatch before handling the outcome, got %v", err)
			}
			if strings.Contains(err.Error(), "sensitive") || strings.Contains(err.Error(), tx.State) {
				t.Error("error message exposed callback values")
			}
			if _, err := client.transactionStore.Take(ctx, "browser", tx.State); !errors.Is(err, model.ErrLoginNotFound) {
				t.Fatalf("failed callback did not consume the login: %v", err)
			}
		})
	}
}

type callbackResultStore struct {
	storage.MemoryTransactionStore
	transaction *model.AuthorizationTransaction
	err         error
}

func (s *callbackResultStore) Take(context.Context, string, string) (*model.AuthorizationTransaction, error) {
	return s.transaction, s.err
}

func TestConsumeAuthorizationCallbackChecksStoreResult(t *testing.T) {
	tx := testPARTransaction(t)
	callback := &model.AuthorizationCallback{
		State: tx.State, Issuer: tx.AuthorizationContext.AuthorizationServer.Issuer, Code: "code",
	}
	expired, wrongState := *tx, *tx
	expired.ExpiresAt = time.Now()
	wrongState.State = "another-state"
	failure := &model.StorageError{Cause: errors.New("store unavailable")}
	for _, tt := range []struct {
		name    string
		tx      *model.AuthorizationTransaction
		takeErr error
		wantErr error
	}{
		{"no transaction", nil, nil, model.ErrLoginNotFound},
		{"expired during retrieval", &expired, nil, model.ErrLoginNotFound},
		{"state mismatch", &wrongState, nil, model.ErrLoginNotFound},
		{"storage failure", tx, failure, failure},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &atProtoOAuthClient{transactionStore: &callbackResultStore{transaction: tt.tx, err: tt.takeErr}}
			got, err := client.consumeAuthorizationCallback(t.Context(), callback, "browser")
			if got != nil || !errors.Is(err, tt.wantErr) {
				t.Fatalf("got transaction %t, error %v; want only %v", got != nil, err, tt.wantErr)
			}
		})
	}
}
