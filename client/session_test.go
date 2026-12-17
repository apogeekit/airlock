package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apogeekit/airlock/httpclient"
	"github.com/apogeekit/airlock/model"
	"github.com/apogeekit/airlock/storage"
)

func sessionClient(t *testing.T, transport roundTripFunc, options ...ClientOption) ATProtoOAuthClient {
	t.Helper()
	client, err := NewATProtoOAuthClient(httpclient.NewHttpClient(transport), net.DefaultResolver, options...)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

type sessionResult struct {
	session *model.Session
	err     error
}

func getSessionAsync(ctx context.Context, client ATProtoOAuthClient, id string) <-chan sessionResult {
	result := make(chan sessionResult, 1)
	go func() {
		session, err := client.GetSession(ctx, id)
		result <- sessionResult{session, err}
	}()
	return result
}

type interleavedSessionStore struct {
	storage.MemorySessionStore
	before, after func()
}

func (s *interleavedSessionStore) Refresh(ctx context.Context, id string, expected *model.Session, refresh storage.RefreshFunc) error {
	if s.before != nil {
		s.before()
	}
	err := s.MemorySessionStore.Refresh(ctx, id, expected, refresh)
	if s.after != nil {
		s.after()
	}
	return err
}

func TestGetSessionRechecksAfterLock(t *testing.T) {
	for _, change := range []string{"already refreshed", "different account", "new login after commit"} {
		t.Run(change, func(t *testing.T) {
			ctx := t.Context()
			metadata, key := testClientCredentials(t)
			store := &interleavedSessionStore{}
			session := testRefreshSession(t, key)
			session.AccessTokenExpiresAt = time.Now().Add(20 * time.Second)
			save := func(session *model.Session) {
				if err := store.Save(ctx, "id", session); err != nil {
					t.Fatal(err)
				}
			}
			save(session)
			store.before = func() {
				if change == "different account" {
					session.AuthorizationContext.Identity.DID = "did:web:bob.example.com"
					save(session)
					return
				}
				err := store.MemorySessionStore.Refresh(ctx, "id", session, func(_ context.Context, current *model.Session) (*model.Session, error) {
					current.AccessToken, current.RefreshToken = "new-access", "new-refresh"
					current.AccessTokenExpiresAt = time.Now().Add(time.Hour)
					return current, nil
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			if change == "new login after commit" {
				store.after = func() {
					other := testRefreshSession(t, key)
					other.AccessTokenExpiresAt = time.Now().Add(time.Hour)
					save(other)
				}
			}
			client := sessionClient(t, func(req *http.Request) (*http.Response, error) {
				req.Body.Close()
				return nil, errors.New("unexpected refresh after another writer updated the session")
			}, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))
			got, err := client.GetSession(ctx, "id")
			if change == "already refreshed" {
				if err != nil || got == nil || got.AccessToken != "new-access" || got.RefreshToken != "new-refresh" {
					t.Fatalf("did not use the updated session: %v", err)
				}
			} else if got != nil || !errors.Is(err, storage.ErrSessionChanged) {
				t.Errorf("login changed: got session %t, error %v", got != nil, err)
			}
		})
	}
}

func TestGetSessionRefreshPolicy(t *testing.T) {
	ctx := t.Context()
	metadata, key := testClientCredentials(t)
	store := storage.NewMemorySessionStore()
	var calls int
	client := sessionClient(t, func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()
		calls++
		if calls == 1 {
			return dpopResponse(http.StatusServiceUnavailable, "nonce", http.NoBody), nil
		}
		const body = `{"access_token":"new","token_type":"DPoP","scope":"atproto","sub":"did:web:alice.example.com"}`
		return dpopResponse(http.StatusOK, "latest", io.NopCloser(strings.NewReader(body))), nil
	}, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store), WithRefreshBuffer(0))
	if got, err := client.GetSession(ctx, "missing"); got != nil || !errors.Is(err, storage.ErrSessionNotFound) {
		t.Errorf("missing session: %v", err)
	}
	session := testRefreshSession(t, key)
	if err := store.Save(ctx, "id", session); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := client.GetSession(canceled, "id"); got != nil || !errors.Is(err, context.Canceled) || calls != 0 {
		t.Errorf("canceled retrieval: %v", err)
	}
	for _, deadline := range []time.Time{{}, time.Now().Add(15 * time.Second)} {
		session := testRefreshSession(t, key)
		session.AccessTokenExpiresAt = deadline
		if err := store.Save(ctx, "id", session); err != nil {
			t.Fatal(err)
		}
		if got, err := client.GetSession(ctx, "id"); err != nil || got.AccessToken != session.AccessToken || calls != 0 {
			t.Fatalf("unexpected early refresh: %v", err)
		}
	}
	noRefresh := testRefreshSession(t, key)
	noRefresh.RefreshToken = ""
	if err := store.Save(ctx, "id", noRefresh); err != nil {
		t.Fatal(err)
	}
	if got, err := client.GetSession(ctx, "id"); got != nil || !errors.Is(err, model.ErrSessionExpired) ||
		!errors.Is(err, model.ErrReauthenticationRequired) || calls != 0 {
		t.Errorf("expired session without a refresh token: %v", err)
	}
	if err := store.Save(ctx, "id", session); err != nil {
		t.Fatal(err)
	}
	if got, err := client.GetSession(ctx, "id"); got != nil || err == nil || calls != 1 {
		t.Fatal("expected the first refresh to fail")
	}
	for range 2 {
		got, err := client.GetSession(ctx, "id")
		if err != nil || got.AccessToken != "new" || got.RefreshToken != session.RefreshToken || !got.AccessTokenExpiresAt.IsZero() || calls != 2 {
			t.Fatalf("expected a single successful refresh without rotation: %v", err)
		}
	}
}

func TestGetSessionNonceRetry(t *testing.T) {
	ctx := t.Context()
	metadata, key := testClientCredentials(t)
	session := testRefreshSession(t, key)
	var store storage.SessionStore = storage.NewMemorySessionStore()
	if err := store.Save(ctx, "id", session); err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"grant_type":            {"refresh_token"},
		"refresh_token":         {session.RefreshToken},
		"client_id":             {session.ClientID},
		"client_assertion_type": {jwtBearerAssertionType},
	}
	transport := tokenNonceChallenge(t, form, session.AuthorizationContext.AuthorizationServer.Issuer, "from-login", key, session.DPoPKey())
	client := sessionClient(t, transport, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))
	for range 2 {
		got, err := client.GetSession(ctx, "id")
		if err != nil || got == nil || got.RefreshToken != "sensitive-refresh" {
			t.Fatalf("failed to load the committed rotation: %v", err)
		}
	}
}

func TestGetSessionUsesRotatedTokenAtNextRefreshWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		metadata, key := testClientCredentials(t)
		store := storage.NewMemorySessionStore()
		session := testRefreshSession(t, key)
		if err := store.Save(ctx, "id", session); err != nil {
			t.Fatal(err)
		}
		var calls int
		client := sessionClient(t, func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			calls++
			token := req.PostFormValue("refresh_token")
			switch {
			case calls == 1 && token == session.RefreshToken:
				return dpopResponse(http.StatusOK, "first", io.NopCloser(strings.NewReader(tokenResponseJSON))), nil
			case calls == 2 && token == "sensitive-refresh":
				body := strings.ReplaceAll(tokenResponseJSON, "sensitive-", "next-")
				return dpopResponse(http.StatusOK, "second", io.NopCloser(strings.NewReader(body))), nil
			default:
				return nil, errors.New("unexpected refresh or reuse of a spent token")
			}
		}, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))

		first, err := client.GetSession(ctx, "id")
		if err != nil || calls != 1 || first.RefreshToken != "sensitive-refresh" {
			t.Fatalf("initial rotation: %v", err)
		}
		time.Sleep(time.Hour - model.DefaultRefreshBuffer - time.Nanosecond)
		if got, err := client.GetSession(ctx, "id"); err != nil || calls != 1 || got.AccessToken != first.AccessToken {
			t.Fatalf("unexpected refresh before the window: %v", err)
		}
		time.Sleep(time.Nanosecond)
		got, err := client.GetSession(ctx, "id")
		if err != nil || calls != 2 || got.AccessToken != "next-access" || got.RefreshToken != "next-refresh" {
			t.Fatalf("second rotation at the refresh boundary: %v", err)
		}
	})
}

func TestGetSessionConcurrentRotation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const callersPerSession = 32
		ctx := t.Context()
		metadata, key := testClientCredentials(t)
		store := storage.NewMemorySessionStore()
		release := make(chan struct{})
		var calls [2]atomic.Int32
		transport := func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			id := req.PostFormValue("refresh_token")
			switch id {
			case "phone":
				calls[0].Add(1)
			case "laptop":
				calls[1].Add(1)
			default:
				return nil, errors.New("unexpected refresh token")
			}
			<-release
			body := strings.ReplaceAll(tokenResponseJSON, "sensitive-", id+"-")
			return dpopResponse(http.StatusOK, "latest", io.NopCloser(strings.NewReader(body))), nil
		}
		options := []ClientOption{WithSessionStore(store), WithAuthorization(metadata, key, storage.NewMemoryTransactionStore())}
		clients := []ATProtoOAuthClient{sessionClient(t, transport, options...), sessionClient(t, transport, options...)}
		results := make(map[string][]<-chan sessionResult)
		leaderCtx, cancel := context.WithCancel(ctx)
		var leader <-chan sessionResult
		for _, id := range []string{"phone", "laptop"} {
			session := testRefreshSession(t, key)
			session.RefreshToken = id
			if err := store.Save(ctx, id, session); err != nil {
				t.Fatal(err)
			}
			if id == "phone" {
				leader = getSessionAsync(leaderCtx, clients[0], id)
				synctest.Wait()
			}
			for i := range callersPerSession {
				results[id] = append(results[id], getSessionAsync(ctx, clients[i%2], id))
			}
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		if len(leader) != 1 {
			t.Error("canceled initiator still waiting for the refresh")
		}
		if calls[0].Load() != 1 || calls[1].Load() != 1 {
			t.Errorf("in-flight refreshes: phone %d, laptop %d; want one each", calls[0].Load(), calls[1].Load())
		}
		for id, replies := range results {
			for _, reply := range replies {
				if len(reply) != 0 {
					t.Errorf("%s caller returned before rotation completed", id)
				}
			}
			old, err := store.Get(ctx, id)
			if err != nil || old.RefreshToken != id || old.AccessToken != "sensitive-old-access" {
				t.Errorf("incomplete snapshot during refresh: %v", err)
			}
		}
		close(release)
		synctest.Wait()
		if got := <-leader; got.session != nil || !errors.Is(got.err, context.Canceled) {
			t.Errorf("canceled initiator: %v", got.err)
		}
		for id, replies := range results {
			for _, reply := range replies {
				got := <-reply
				if got.err != nil || got.session == nil || got.session.AccessToken != id+"-access" ||
					got.session.RefreshToken != id+"-refresh" || got.session.Scope != "atproto" {
					t.Fatalf("incorrect refresh result for %s: %v", id, got.err)
				}
				got.session.RefreshToken = "changed"
			}
			stored, err := store.Get(ctx, id)
			if err != nil || stored.AccessToken != id+"-access" || stored.RefreshToken != id+"-refresh" ||
				stored.AccessTokenLifetime != time.Hour {
				t.Fatalf("rotation was not persisted for %s: %v", id, err)
			}
			if nonce, err := stored.DPoPNonces().Get(tokenEndpoint); err != nil || nonce != "latest" {
				t.Error("rotation lost the final DPoP nonce")
			}
		}
		if calls[0].Load() != 1 || calls[1].Load() != 1 {
			t.Error("a waiter reused a spent refresh token")
		}
	})
}

func TestGetSessionDoesNotUndoConcurrentWrites(t *testing.T) {
	for _, action := range []string{"logout", "replace", "delete and recreate"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				metadata, key := testClientCredentials(t)
				store := storage.NewMemorySessionStore()
				session := testRefreshSession(t, key)
				if err := store.Save(ctx, "id", session); err != nil {
					t.Fatal(err)
				}
				release := make(chan struct{})
				var calls atomic.Int32
				client := sessionClient(t, func(req *http.Request) (*http.Response, error) {
					req.Body.Close()
					calls.Add(1)
					<-release
					return dpopResponse(http.StatusOK, "latest", io.NopCloser(strings.NewReader(tokenResponseJSON))), nil
				}, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))
				reply := getSessionAsync(ctx, client, "id")
				synctest.Wait()
				if action != "replace" {
					if err := client.DeleteSession(ctx, "id"); err != nil {
						t.Fatal(err)
					}
				} else if err := session.DPoPNonces().Set(tokenEndpoint, "newer-nonce"); err != nil {
					t.Fatal(err)
				}
				want := storage.ErrSessionNotFound
				if action != "logout" {
					if err := store.Save(ctx, "id", session); err != nil {
						t.Fatal(err)
					}
					want = storage.ErrSessionChanged
				}
				waiter := getSessionAsync(ctx, client, "id")
				synctest.Wait()
				close(release)
				if got := <-reply; got.session != nil || !errors.Is(got.err, want) {
					t.Errorf("stale result: got session %t, error %v; want %v", got.session != nil, got.err, want)
				}
				if got := <-waiter; got.session != nil || !errors.Is(got.err, want) || calls.Load() != 1 {
					t.Errorf("spent token replay: requests %d, error %v; want one request and %v", calls.Load(), got.err, want)
				}
				stored, err := store.Get(ctx, "id")
				if action == "logout" {
					if stored != nil || !errors.Is(err, storage.ErrSessionNotFound) {
						t.Error("refresh resurrected a logged-out session")
					}
				} else if err != nil || stored.AccessToken != session.AccessToken || stored.RefreshToken != session.RefreshToken {
					t.Error("refresh overwrote a newer session")
				} else if nonce, _ := stored.DPoPNonces().Get(tokenEndpoint); action == "replace" && nonce != "newer-nonce" {
					t.Error("refresh overwrote a newer nonce")
				}
			})
		})
	}
}

type failingRotationStore struct {
	storage.MemorySessionStore
	release chan struct{}
	err     error
}

func (s *failingRotationStore) Refresh(ctx context.Context, id string, expected *model.Session, refresh storage.RefreshFunc) error {
	return s.MemorySessionStore.Refresh(ctx, id, expected, func(ctx context.Context, current *model.Session) (*model.Session, error) {
		next, err := refresh(ctx, current)
		if err != nil || next == nil {
			return nil, err
		}
		<-s.release
		return nil, &model.StorageError{Cause: s.err}
	})
}

func TestGetSessionCommitFailureAndCanceledWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		metadata, key := testClientCredentials(t)
		store := &failingRotationStore{release: make(chan struct{}), err: errors.New("commit failed")}
		if err := store.Save(ctx, "id", testRefreshSession(t, key)); err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		transport := func(req *http.Request) (*http.Response, error) {
			req.Body.Close()
			calls.Add(1)
			return dpopResponse(http.StatusOK, "latest", io.NopCloser(strings.NewReader(tokenResponseJSON))), nil
		}
		auth := WithAuthorization(metadata, key, storage.NewMemoryTransactionStore())
		client := sessionClient(t, transport, auth, WithSessionStore(store))
		first := getSessionAsync(ctx, client, "id")
		synctest.Wait()
		second := getSessionAsync(ctx, client, "id")
		waiting, cancel := context.WithCancel(ctx)
		third := getSessionAsync(waiting, client, "id")
		synctest.Wait()
		cancel()
		synctest.Wait()
		if len(first) != 0 || len(second) != 0 || len(third) != 1 {
			t.Error("only the canceled waiter should return before persistence")
		}
		close(store.release)
		if got := <-third; got.session != nil || !errors.Is(got.err, context.Canceled) {
			t.Errorf("canceled waiter: %v", got.err)
		}
		for _, result := range []sessionResult{<-first, <-second} {
			var storageErr *model.StorageError
			if result.session != nil || !errors.Is(result.err, store.err) || !errors.As(result.err, &storageErr) {
				t.Errorf("expected only the persistence error, got session %t, error %v", result.session != nil, result.err)
			}
		}
		other := sessionClient(t, transport, auth, WithSessionStore(store))
		if got, err := other.GetSession(ctx, "id"); got != nil || !errors.Is(err, model.ErrRefreshUncertain) || calls.Load() != 1 {
			t.Error("a later request reused credentials after a failed commit")
		}
	})
}

func TestGetSessionFailedRefresh(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   error
	}{
		{"rejected", 400, `{"error":"invalid_grant","error_description":"sensitive"}`, model.ErrInvalidGrant},
		{"rejection without headers", 400, `{"error":"invalid_grant"}`, model.ErrInvalidGrant},
		{"timeout", 0, "", model.ErrRefreshUncertain},
		{"success without nonce", 200, tokenResponseJSON, model.ErrRefreshUncertain},
		{"unusable success", 200, `{"refresh_token":"sensitive"}`, model.ErrRefreshUncertain},
		{"wrong DID", 200, strings.Replace(tokenResponseJSON, "alice", "bob", 1), model.ErrTokenSubjectMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			metadata, key := testClientCredentials(t)
			store := storage.NewMemorySessionStore()
			original := testRefreshSession(t, key)
			if err := store.Save(ctx, "id", original); err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			transport := func(req *http.Request) (*http.Response, error) {
				req.Body.Close()
				calls.Add(1)
				if tc.status == 0 {
					return nil, context.DeadlineExceeded
				}
				resp := dpopResponse(tc.status, "next", io.NopCloser(strings.NewReader(tc.body)))
				switch tc.name {
				case "rejection without headers":
					resp.Header = nil
				case "success without nonce":
					resp.Header.Del("DPoP-Nonce")
				}
				return resp, nil
			}
			auth := WithAuthorization(metadata, key, storage.NewMemoryTransactionStore())
			client := sessionClient(t, transport, auth, WithSessionStore(store))
			got, err := client.GetSession(ctx, "id")
			if got != nil || !errors.Is(err, tc.want) || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("expected a redacted %v error without credentials", tc.want)
			}
			if tc.status == 0 && !errors.Is(err, context.DeadlineExceeded) {
				t.Error("lost the timeout cause")
			}
			wantNext := model.ErrRefreshUncertain
			if tc.want != model.ErrRefreshUncertain {
				wantNext = storage.ErrSessionNotFound
				if !errors.Is(err, model.ErrReauthenticationRequired) {
					t.Error("terminal failure did not require a new login")
				}
			}
			other := sessionClient(t, transport, auth, WithSessionStore(store))
			if got, err := other.GetSession(ctx, "id"); got != nil || !errors.Is(err, wantNext) || calls.Load() != 1 {
				t.Fatalf("second client: requests %d, error %v", calls.Load(), err)
			}
			if err := store.Save(ctx, "id", testRefreshSession(t, key)); err != nil {
				t.Fatalf("failed rotation blocked a new login: %v", err)
			}
		})
	}
}

func TestGetSessionGatewayFailureBlocksReplay(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		nonce  string
		save   bool
	}{
		{"502", http.StatusBadGateway, "", false},
		{"504", http.StatusGatewayTimeout, "", false},
		{"502 with nonce", http.StatusBadGateway, "nonce", false},
		{"504 with nonce", http.StatusGatewayTimeout, "nonce", false},
		{"504 during nonce update", http.StatusGatewayTimeout, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			metadata, key := testClientCredentials(t)
			store := storage.NewMemorySessionStore()
			session := testRefreshSession(t, key)
			if err := store.Save(ctx, "id", session); err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			transport := func(req *http.Request) (*http.Response, error) {
				req.Body.Close()
				calls.Add(1)
				if tc.save {
					if err := session.DPoPNonces().Set(tokenEndpoint, "updated"); err != nil {
						return nil, err
					}
					if err := store.Save(ctx, "id", session); err != nil {
						return nil, err
					}
				}
				return dpopResponse(tc.status, tc.nonce, io.NopCloser(strings.NewReader("upstream response lost"))), nil
			}
			options := []ClientOption{WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store)}
			client := sessionClient(t, transport, options...)
			got, err := client.GetSession(ctx, "id")
			var endpoint *model.TokenEndpointError
			if got != nil || !errors.Is(err, model.ErrRefreshUncertain) || !errors.As(err, &endpoint) || endpoint.StatusCode != tc.status {
				t.Errorf("expected uncertain gateway failure, got %v", err)
			}
			if tc.save && !errors.Is(err, storage.ErrSessionChanged) {
				t.Error("lost the concurrent write conflict")
			}
			if err := store.Save(ctx, "id", session); !errors.Is(err, storage.ErrSessionChanged) {
				t.Errorf("stale Save after gateway failure: %v", err)
			}
			other := sessionClient(t, transport, options...)
			if got, err := other.GetSession(ctx, "id"); got != nil || !errors.Is(err, model.ErrRefreshUncertain) || calls.Load() != 1 {
				t.Errorf("subsequent GetSession: requests %d, error %v", calls.Load(), err)
			}
		})
	}
}

func TestGetSessionTransientFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"server unavailable", nil},
		{"DNS", &net.DNSError{Err: "sensitive-name"}},
		{"connect", &net.OpError{Op: "dial", Err: errors.New("sensitive-address")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			metadata, key := testClientCredentials(t)
			store := storage.NewMemorySessionStore()
			if err := store.Save(ctx, "id", testRefreshSession(t, key)); err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			client := sessionClient(t, func(req *http.Request) (*http.Response, error) {
				req.Body.Close()
				if calls.Add(1) == 1 {
					if tc.err != nil {
						return nil, tc.err
					}
					return dpopResponse(503, "next", io.NopCloser(strings.NewReader(`{"error":"temporarily_unavailable"}`))), nil
				}
				return dpopResponse(200, "latest", io.NopCloser(strings.NewReader(tokenResponseJSON))), nil
			}, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))
			got, err := client.GetSession(ctx, "id")
			if got != nil || err == nil || errors.Is(err, model.ErrRefreshUncertain) ||
				errors.Is(err, model.ErrReauthenticationRequired) || strings.Contains(err.Error(), "sensitive") || calls.Load() != 1 {
				t.Fatal("expected only a safe transient failure")
			}
			if got, err := client.GetSession(ctx, "id"); err != nil || got == nil || calls.Load() != 2 {
				t.Errorf("transient failure blocked a later request: %v", err)
			}
		})
	}
}

func TestGetSessionInvalidGrantDoesNotDeleteNewerRevision(t *testing.T) {
	ctx := t.Context()
	metadata, key := testClientCredentials(t)
	store := storage.NewMemorySessionStore()
	session := testRefreshSession(t, key)
	if err := store.Save(ctx, "id", session); err != nil {
		t.Fatal(err)
	}
	newLogin := testRefreshSession(t, key)
	newLogin.AccessToken, newLogin.RefreshToken = "newer", "other-refresh"
	newLogin.AccessTokenExpiresAt = time.Now().Add(time.Hour)
	client := sessionClient(t, func(req *http.Request) (*http.Response, error) {
		req.Body.Close()
		if err := store.Save(ctx, "id", newLogin); err != nil {
			return nil, err
		}
		return dpopResponse(400, "nonce", io.NopCloser(strings.NewReader(`{"error":"invalid_grant"}`))), nil
	}, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))
	if got, err := client.GetSession(ctx, "id"); got != nil || !errors.Is(err, storage.ErrSessionChanged) {
		t.Errorf("stale rejection: got session %t, error %v", got != nil, err)
	}
	if got, err := client.GetSession(ctx, "id"); err != nil || got.AccessToken != "newer" {
		t.Errorf("lost the newer session: %v", err)
	}
}

func TestGetSessionMissingClientKey(t *testing.T) {
	metadata, key := testClientCredentials(t)
	ctx := t.Context()
	store := storage.NewMemorySessionStore()
	client := sessionClient(t, func(req *http.Request) (*http.Response, error) {
		req.Body.Close()
		t.Error("attempted a grant with a different signing key")
		return nil, io.ErrUnexpectedEOF
	}, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))
	for _, fresh := range []bool{true, false} {
		session := testRefreshSession(t, testDPoPKey(t))
		if fresh {
			session.AccessTokenExpiresAt = time.Now().Add(time.Hour)
		}
		if err := store.Save(ctx, "id", session); err != nil {
			t.Fatal(err)
		}
		got, err := client.GetSession(ctx, "id")
		if got != nil || !errors.Is(err, model.ErrSigningKeyUnavailable) || !errors.Is(err, model.ErrReauthenticationRequired) {
			t.Errorf("missing key: got session %t, error %v", got != nil, err)
		}
	}
}

func TestSessionStoreWithoutRefreshCoordination(t *testing.T) {
	ctx := t.Context()
	metadata, key := testClientCredentials(t)
	store := struct{ storage.SessionStore }{storage.NewMemorySessionStore()}
	client := sessionClient(t, func(req *http.Request) (*http.Response, error) {
		req.Body.Close()
		t.Error("attempted an uncoordinated refresh")
		return nil, io.ErrUnexpectedEOF
	}, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))
	session := testRefreshSession(t, key)
	session.AccessTokenExpiresAt = time.Now().Add(20 * time.Second)
	if err := store.Save(ctx, "id", session); err != nil {
		t.Fatal(err)
	}
	if got, err := client.GetSession(ctx, "id"); err != nil || got.AccessToken != session.AccessToken {
		t.Errorf("expected a usable access token: %v", err)
	}
	if err := store.Save(ctx, "id", testRefreshSession(t, key)); err != nil {
		t.Fatal(err)
	}
	if got, err := client.GetSession(ctx, "id"); got != nil || !errors.Is(err, model.ErrReauthenticationRequired) {
		t.Errorf("expired uncoordinated session: %v", err)
	}
	if err := client.DeleteSession(ctx, "id"); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteSession(t *testing.T) {
	ctx := t.Context()
	metadata, key := testClientCredentials(t)
	var store storage.SessionStore = storage.NewMemorySessionStore()
	client := sessionClient(t, nil, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))
	if err := store.Save(ctx, "id", testRefreshSession(t, key)); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := client.DeleteSession(canceled, "id"); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled logout: %v", err)
	}
	if err := client.DeleteSession(ctx, "id"); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteSession(ctx, "id"); !errors.Is(err, storage.ErrSessionNotFound) {
		t.Errorf("repeat logout: %v", err)
	}
	got, err := client.GetSession(ctx, "id")
	if got != nil || !errors.Is(err, storage.ErrSessionNotFound) || !errors.Is(err, model.ErrReauthenticationRequired) {
		t.Errorf("after logout: got session %t, error %v", got != nil, err)
	}
}

type unavailableSessionStore struct {
	storage.SessionStore
	err error
}

func (s unavailableSessionStore) Get(context.Context, string) (*model.Session, error) {
	return nil, s.err
}

func (s unavailableSessionStore) Delete(context.Context, string) error {
	return s.err
}

func TestSessionStorageFailure(t *testing.T) {
	metadata, key := testClientCredentials(t)
	cause := errors.New("sensitive-backend-data")
	store := unavailableSessionStore{err: cause}
	client := sessionClient(t, nil, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))
	got, err := client.GetSession(t.Context(), "id")
	if got != nil {
		t.Fatal("returned credentials after a storage failure")
	}
	for _, err := range []error{err, client.DeleteSession(t.Context(), "id")} {
		var storageErr *model.StorageError
		if !errors.As(err, &storageErr) || !errors.Is(err, cause) || errors.Is(err, model.ErrReauthenticationRequired) ||
			strings.Contains(err.Error(), "sensitive") {
			t.Fatal("expected a redacted storage error with its original cause")
		}
	}
}
