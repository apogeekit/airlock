package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apogeekit/airlock/internal/model"
	"github.com/apogeekit/airlock/storage"
)

func TestSessionStoreValidationAndBackendFailure(t *testing.T) {
	key := make([]byte, 32)
	if _, err := NewSessionStore(nil, key); err == nil {
		t.Fatal("accepted a nil database")
	}
	failure := errors.New("private connection detail")
	db := sql.OpenDB(unavailableConnector{failure})
	defer db.Close()
	if _, err := NewSessionStore(db, []byte("short")); err == nil {
		t.Fatal("accepted an invalid key")
	}
	store, err := NewSessionStore(db, key)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := store.Save(ctx, "id", nil); err == nil || errors.Is(err, failure) {
		t.Fatalf("invalid session reached the database: %v", err)
	}
	if err := store.Refresh(ctx, "id", nil, nil); err == nil || errors.Is(err, failure) {
		t.Fatalf("nil callback reached the database: %v", err)
	}
	never := func(context.Context, *storage.Session) (*storage.Session, error) {
		t.Error("refresh ran despite a database failure")
		return nil, nil
	}
	_, getErr := store.Get(ctx, "id")
	for _, err := range []error{getErr, store.Delete(ctx, "id"), store.Refresh(ctx, "id", nil, never),
		store.UpdatePDSNonce(ctx, "id", nil, "nonce")} {
		var backend *storage.StorageError
		if !errors.As(err, &backend) || !errors.Is(err, failure) || strings.Contains(err.Error(), "private") {
			t.Errorf("unprotected backend error: %v", err)
		}
	}
}

func TestRefreshDeadlineWithPartialResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		next, err := rotate(t.Context(), nil, func(ctx context.Context, _ *storage.Session) (*storage.Session, error) {
			<-ctx.Done()
			return &storage.Session{}, ctx.Err()
		})
		if next != nil || !errors.Is(err, storage.ErrRefreshUncertain) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("partial result after deadline: %v", err)
		}
	})
}

func TestSessionStoreConfig(t *testing.T) {
	db := sql.OpenDB(unavailableConnector{errors.New("offline")})
	defer db.Close()
	key := make([]byte, 32)
	for _, config := range []SessionStoreConfig{
		{},
		{ActiveKeyVersion: 2, Keys: map[int32][]byte{1: key}},
		{ActiveKeyVersion: 1, Keys: map[int32][]byte{1: key, 0: key}},
		{ActiveKeyVersion: 1, Keys: map[int32][]byte{1: key, 2: []byte("bad")}},
		{ActiveKeyVersion: 1, Keys: map[int32][]byte{1: key}, MaxAge: -time.Second},
		{ActiveKeyVersion: 1, Keys: map[int32][]byte{1: key}, MaxAge: time.Nanosecond},
	} {
		if _, err := NewSessionStoreWithConfig(db, config); err == nil {
			t.Error("invalid configuration accepted")
		}
	}
	cfg := SessionStoreConfig{ActiveKeyVersion: 1, Keys: map[int32][]byte{1: key}}
	if _, err := NewSessionStoreWithConfig(db, cfg); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%v %#v", cfg, cfg); got != "SessionStoreConfig{redacted} SessionStoreConfig{redacted}" {
		t.Error("session key configuration exposed in logs")
	}
}

func TestWaiterRefreshError(t *testing.T) {
	expired := &storage.Session{AccessToken: "old", AccessTokenExpiresAt: time.Now().Add(-time.Hour)}
	row := sessionRow{session: expired, failed: true}
	if done, err := row.refreshResult(expired); !done || !errors.Is(err, model.ErrSessionExpired) {
		t.Fatal("waiter lost terminal token expiry")
	}
	for _, current := range []*storage.Session{
		{AccessToken: "new"},
		{AccessToken: "old", RefreshToken: "new"},
	} {
		for _, row := range []sessionRow{
			{session: current, failed: true},
			{session: current, pending: true},
			{session: current, pending: true, blocked: true},
		} {
			if done, err := row.refreshResult(expired); !done || err != nil {
				t.Fatalf("waiter inherited a later rotation: %v", err)
			}
			if done, err := row.refreshResult(current); done && err == nil {
				t.Fatal("waiter ignored a pending or failed refresh for its own tokens")
			}
		}
	}
}
