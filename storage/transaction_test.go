package storage

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apogeekit/airlock/internal/model"
)

func TestMemoryTransactionStoreRoundTrip(t *testing.T) {
	var store TransactionStore = NewMemoryTransactionStore()
	const endpoint = "https://auth.example/token"
	authorization := &model.AuthorizationContext{
		Identity: model.Identity{DID: "did:plc:ewvi7nxzyoun6zhxrhs64oiz"},
		AuthorizationServer: model.AuthorizationServerMetadata{
			Issuer:        "https://auth.example",
			TokenEndpoint: endpoint,
		},
	}
	client := &model.ClientMetadata{
		ClientID:     "https://app.example/oauth/client-metadata.json",
		RedirectURIs: []string{"https://app.example/oauth/callback"},
		Scope:        "atproto",
		JWKS:         model.JWKS{Keys: []model.JWK{{Kid: "client-key"}}},
	}
	transaction, err := model.NewAuthorizationTransaction(authorization, client, client.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := transaction.DPoPNonces().Set(endpoint, "latest"); err != nil {
		t.Fatal(err)
	}
	want := *transaction
	if err := store.Save(t.Context(), "browser", transaction); err != nil {
		t.Fatal(err)
	}
	// Reusing the caller's struct must not change the pending login.
	*transaction = model.AuthorizationTransaction{}
	got, err := store.Take(t.Context(), "browser", want.State)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, &want) || got.ClientSigningKeyID != "client-key" {
		t.Fatal("transaction changed during storage")
	}
	if got.DPoPKey() != want.DPoPKey() || got.DPoPNonces() != want.DPoPNonces() {
		t.Error("did not retain the original DPoP key and nonce store")
	}
	if nonce, err := got.DPoPNonces().Get(endpoint); err != nil || nonce != "latest" {
		t.Error("stored transaction lost its DPoP nonce")
	}
}

func TestMemoryTransactionStoreSessionBinding(t *testing.T) {
	var store MemoryTransactionStore
	ctx := t.Context()
	deadline := time.Now().Add(time.Minute)
	for _, state := range []string{"first", "second"} {
		transaction := &model.AuthorizationTransaction{State: state, ExpiresAt: deadline}
		if err := store.Save(ctx, "browser", transaction); err != nil {
			t.Fatal(err)
		}
	}
	duplicate := &model.AuthorizationTransaction{State: "first", ExpiresAt: deadline, ClientID: "replacement"}
	for _, session := range []string{"browser", "other"} {
		if err := store.Save(ctx, session, duplicate); !errors.Is(err, ErrDuplicateState) {
			t.Errorf("duplicate Save for %q: %v, want ErrDuplicateState", session, err)
		}
	}
	for _, session := range []string{"other", ""} {
		if got, err := store.Take(ctx, session, "first"); got != nil || !errors.Is(err, model.ErrLoginNotFound) {
			t.Errorf("wrong-session Take for %q: got transaction %t, error %v", session, got != nil, err)
		}
	}
	// Callbacks can arrive in the opposite order to the login attempts.
	for _, state := range []string{"second", "first"} {
		got, err := store.Take(ctx, "browser", state)
		if err != nil || got == nil || got.State != state || got.ClientID != "" {
			t.Fatalf("Take(%q) did not return the original transaction: %v", state, err)
		}
		if got, err := store.Take(ctx, "browser", state); got != nil || !errors.Is(err, model.ErrLoginNotFound) {
			t.Errorf("replayed Take(%q): got transaction %t, error %v", state, got != nil, err)
		}
	}
}

func TestMemoryTransactionStoreExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var store MemoryTransactionStore
		ctx := t.Context()
		deadline := time.Now().Add(time.Second)
		for _, state := range []string{"late", "abandoned", "reused"} {
			if err := store.Save(ctx, "browser", &model.AuthorizationTransaction{State: state, ExpiresAt: deadline}); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(time.Second) // Advance the test clock to the exact deadline.
		if err := store.Save(ctx, "browser", &model.AuthorizationTransaction{State: "expired", ExpiresAt: deadline}); err == nil {
			t.Error("Save accepted an expired transaction")
		}
		if got, err := store.Take(ctx, "browser", "late"); got != nil || !errors.Is(err, model.ErrLoginNotFound) {
			t.Errorf("expired Take: got transaction %t, error %v", got != nil, err)
		}

		fresh := &model.AuthorizationTransaction{State: "reused", ExpiresAt: time.Now().Add(time.Hour)}
		if err := store.Save(ctx, "other", fresh); err != nil {
			t.Fatalf("expired entry blocked a fresh login: %v", err)
		}
		time.Sleep(time.Minute)
		if err := store.Save(ctx, "browser", &model.AuthorizationTransaction{State: "next", ExpiresAt: fresh.ExpiresAt}); err != nil {
			t.Fatal(err)
		}
		if _, ok := store.byState["abandoned"]; ok {
			t.Error("expired login with no callback was not reclaimed")
		}
		if got, err := store.Take(ctx, "other", fresh.State); err != nil || got == nil {
			t.Fatalf("lost unexpired login during cleanup: %v", err)
		}
	})
}

func TestMemoryTransactionStoreInvalidInput(t *testing.T) {
	var store MemoryTransactionStore
	ctx := t.Context()
	transaction := &model.AuthorizationTransaction{State: "state", ExpiresAt: time.Now().Add(time.Minute)}
	if err := store.Save(ctx, "", transaction); err == nil {
		t.Error("Save accepted an empty session ID")
	}
	if err := store.Save(ctx, "browser", nil); err == nil {
		t.Error("Save accepted a nil transaction")
	}
	if err := store.Save(ctx, "browser", &model.AuthorizationTransaction{ExpiresAt: transaction.ExpiresAt}); err == nil {
		t.Error("Save accepted an empty state")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := store.Save(canceled, "browser", transaction); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled Save: %v", err)
	}
	if err := store.Save(ctx, "browser", transaction); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Take(canceled, "browser", transaction.State); got != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("canceled Take: got transaction %t, error %v", got != nil, err)
	}
	if got, err := store.Take(ctx, "browser", transaction.State); err != nil || got == nil {
		t.Fatalf("canceled Take consumed the transaction: %v", err)
	}
}

func TestMemoryTransactionStoreConcurrentSaveAndTake(t *testing.T) {
	var store MemoryTransactionStore
	ctx := t.Context()
	transaction := &model.AuthorizationTransaction{State: "state", ExpiresAt: time.Now().Add(time.Minute)}
	// Release all contenders together rather than letting the first finish
	// before the other goroutines have started.
	concurrently := func(call func()) {
		const callers = 32
		var ready, done sync.WaitGroup
		ready.Add(callers)
		for range callers {
			done.Go(func() {
				ready.Done()
				ready.Wait()
				call()
			})
		}
		done.Wait()
	}
	var saves, takes atomic.Int32
	concurrently(func() {
		err := store.Save(ctx, "browser", transaction)
		if err == nil {
			saves.Add(1)
		} else if !errors.Is(err, ErrDuplicateState) {
			t.Errorf("Save: %v", err)
		}
	})
	concurrently(func() {
		got, err := store.Take(ctx, "browser", transaction.State)
		if err == nil && got != nil && got.State == transaction.State {
			takes.Add(1)
		} else if got != nil || !errors.Is(err, model.ErrLoginNotFound) {
			t.Errorf("Take: got transaction %t, error %v", got != nil, err)
		}
	})
	if saves.Load() != 1 || takes.Load() != 1 {
		t.Errorf("successful saves = %d, takes = %d, want one of each", saves.Load(), takes.Load())
	}
}

// PendingRefreshCount lets external tests check that refresh reservations are released.
func PendingRefreshCount(s *MemorySessionStore) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.refreshing)
}
