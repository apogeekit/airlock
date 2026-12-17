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
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apogeekit/airlock/model"
	"github.com/apogeekit/airlock/storage"
)

func TestCompleteAuthorization(t *testing.T) {
	const issuer = "https://issuer.example"
	const code = "sensitive+code&value"
	ctx := t.Context()
	metadata, key := testClientCredentials(t)
	store := storage.NewMemoryTransactionStore()
	var state, challenge, parProof, tokenProof string
	var tokenCalls int
	post := func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/par" {
			state = req.PostForm.Get("state")
			challenge = req.PostForm.Get("code_challenge")
			parProof = req.Header.Get("DPoP")
			return dpopResponse(http.StatusCreated, "from-par", io.NopCloser(strings.NewReader(parResponseJSON))), nil
		}
		tokenCalls++
		verifier := req.PostForm.Get("code_verifier")
		digest := sha256.Sum256([]byte(verifier))
		if req.PostForm.Get("code") != code || verifier == "" || base64.RawURLEncoding.EncodeToString(digest[:]) != challenge {
			t.Fatal("token request did not use the callback code and original PKCE verifier")
		}
		tokenProof = req.Header.Get("DPoP")
		return dpopResponse(http.StatusOK, "from-token", io.NopCloser(strings.NewReader(tokenResponseJSON))), nil
	}
	client := newAuthorizationTestClient(t, authorizationServerMetadataJSON(issuer), post,
		WithAuthorization(metadata, key, store))
	if _, err := client.StartAuthorization(ctx, "alice.example.com", metadata.Scope, "browser"); err != nil {
		t.Fatal(err)
	}
	query := url.Values{"state": {state}, "iss": {issuer}, "code": {code}}.Encode()

	// Reject invalid attempts without using the owner's single-use login.
	if got, err := client.CompleteAuthorization(ctx, query+"&code=duplicate", "browser"); got != nil || err == nil {
		t.Fatal("accepted a malformed callback")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := client.CompleteAuthorization(canceled, query, "browser"); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: got session %t, error %v", got != nil, err)
	}
	if got, err := client.CompleteAuthorization(ctx, query, "other"); got != nil || !errors.Is(err, model.ErrLoginNotFound) {
		t.Fatalf("wrong session: got session %t, error %v", got != nil, err)
	}

	start := time.Now()
	session, err := client.CompleteAuthorization(ctx, query, "browser")
	if err != nil || session == nil {
		t.Fatalf("expected a session, got error %v", err)
	}
	if session.AuthorizationContext.Identity.DID != "did:web:alice.example.com" ||
		session.AuthorizationContext.AuthorizationServer.Issuer != issuer ||
		session.ClientID != metadata.ClientID || session.ClientSigningKeyID != metadata.JWKS.Keys[0].Kid {
		t.Error("session does not match the original login")
	}
	if session.AccessToken != "sensitive-access" || session.RefreshToken != "sensitive-refresh" || session.Scope != "atproto" ||
		session.AccessTokenExpiresAt.Before(start.Add(time.Hour)) || session.AccessTokenExpiresAt.After(time.Now().Add(time.Hour)) {
		t.Error("session does not match the granted tokens, scopes and lifetime")
	}
	verifyDPoPProof(t, parProof, &session.DPoPKey().PublicKey)
	if proof := verifyDPoPProof(t, tokenProof, &session.DPoPKey().PublicKey); proof.Nonce != "from-par" {
		t.Error("exchange lost the PAR nonce")
	}
	if nonce, err := session.DPoPNonces().Get(session.AuthorizationContext.AuthorizationServer.TokenEndpoint); err != nil || nonce != "from-token" {
		t.Error("session lost the token endpoint nonce")
	}
	if got, err := client.CompleteAuthorization(ctx, query, "browser"); got != nil || !errors.Is(err, model.ErrLoginNotFound) {
		t.Fatalf("replay: got session %t, error %v", got != nil, err)
	}
	if tokenCalls != 1 {
		t.Fatalf("token requests = %d, want one", tokenCalls)
	}
}

func TestCompleteAuthorizationCountsBodyReadAgainstTokenLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tx := testTokenTransaction(t)
		var receivedAt time.Time
		client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
			req.Body.Close()
			time.Sleep(time.Second)
			receivedAt = time.Now()
			reader, writer := io.Pipe()
			go func() {
				defer writer.Close()
				time.Sleep(2 * time.Second)
				io.WriteString(writer, tokenResponseJSON)
			}()
			return dpopResponse(http.StatusOK, "latest", reader), nil
		}))
		client.signingKey = testDPoPKey(t)
		client.transactionStore = storage.NewMemoryTransactionStore()
		if err := client.transactionStore.Save(t.Context(), "browser", tx); err != nil {
			t.Fatal(err)
		}
		query := url.Values{"state": {tx.State}, "iss": {tx.AuthorizationContext.AuthorizationServer.Issuer}, "code": {"code"}}
		got, err := client.CompleteAuthorization(t.Context(), query.Encode(), "browser")
		if err != nil {
			t.Fatal(err)
		}
		if want := receivedAt.Add(time.Hour); !got.AccessTokenExpiresAt.Equal(want) || got.AccessTokenLifetime != time.Hour {
			t.Errorf("expiry = %v, want %v from receipt of headers", got.AccessTokenExpiresAt, want)
		}

		// The login must still be valid when the body finishes, not just at receipt.
		short := testTokenTransaction(t)
		short.ExpiresAt = time.Now().Add(2 * time.Second)
		if err := client.transactionStore.Save(t.Context(), "browser", short); err != nil {
			t.Fatal(err)
		}
		query.Set("state", short.State)
		if got, err := client.CompleteAuthorization(t.Context(), query.Encode(), "browser"); got != nil || !errors.Is(err, model.ErrLoginNotFound) {
			t.Errorf("login expired during token read: got session %t, error %v", got != nil, err)
		}
	})
}

func TestCompleteAuthorizationConcurrentCallbacks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		tx := testTokenTransaction(t)
		release := make(chan struct{})
		var exchanges, sessions, rejected atomic.Int32
		client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
			req.Body.Close()
			exchanges.Add(1)
			<-release
			return dpopResponse(http.StatusOK, "latest", io.NopCloser(strings.NewReader(tokenResponseJSON))), nil
		}))
		client.signingKey = testDPoPKey(t)
		client.transactionStore = storage.NewMemoryTransactionStore()
		if err := client.transactionStore.Save(ctx, "browser", tx); err != nil {
			t.Fatal(err)
		}
		query := url.Values{
			"state": {tx.State}, "iss": {tx.AuthorizationContext.AuthorizationServer.Issuer}, "code": {"code"},
		}.Encode()
		const callers = 32
		for range callers {
			go func() {
				session, err := client.CompleteAuthorization(ctx, query, "browser")
				switch {
				case session != nil && err == nil:
					sessions.Add(1)
				case session == nil && errors.Is(err, model.ErrLoginNotFound):
					rejected.Add(1)
				default:
					t.Errorf("unexpected callback result: session %t, error %v", session != nil, err)
				}
			}()
		}
		// All replays must be rejected while the winner is still exchanging the code.
		synctest.Wait()
		if rejected.Load() != callers-1 {
			t.Errorf("rejected %d concurrent callbacks, want %d", rejected.Load(), callers-1)
		}
		close(release)
		synctest.Wait()
		if exchanges.Load() != 1 || sessions.Load() != 1 {
			t.Errorf("token exchanges = %d, sessions = %d; want one of each", exchanges.Load(), sessions.Load())
		}
	})
}

func TestCompleteAuthorizationRejectsWrongAccount(t *testing.T) {
	ctx := t.Context()
	tx := testTokenTransaction(t)
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		req.Body.Close()
		body := strings.Replace(tokenResponseJSON, "alice", "bob", 1)
		return dpopResponse(http.StatusOK, "latest", io.NopCloser(strings.NewReader(body))), nil
	}))
	client.signingKey = testDPoPKey(t)
	client.transactionStore = storage.NewMemoryTransactionStore()
	if err := client.transactionStore.Save(ctx, "browser", tx); err != nil {
		t.Fatal(err)
	}
	query := url.Values{
		"state": {tx.State}, "iss": {tx.AuthorizationContext.AuthorizationServer.Issuer}, "code": {"sensitive-code"},
	}.Encode()
	got, err := client.CompleteAuthorization(ctx, query, "browser")
	if got != nil || err == nil || !strings.Contains(err.Error(), "subject") || strings.Contains(err.Error(), "sensitive") {
		t.Fatalf("expected account mismatch without tokens, got session %t, error %v", got != nil, err)
	}
	if _, err := client.CompleteAuthorization(ctx, query, "browser"); !errors.Is(err, model.ErrLoginNotFound) {
		t.Errorf("failed exchange did not consume the transaction: %v", err)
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

func TestCompleteAuthorizationCallbackErrors(t *testing.T) {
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
			got, err := client.CompleteAuthorization(ctx, query, "browser")
			if got != nil || err == nil {
				t.Fatalf("got session %t, error %v; want only an error", got != nil, err)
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
