package postgres

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"testing/synctest"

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
