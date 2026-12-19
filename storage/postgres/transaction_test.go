package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	"github.com/apogeekit/airlock/storage"
)

type unavailableConnector struct{ failure error }

func (c unavailableConnector) Connect(context.Context) (driver.Conn, error) {
	return nil, c.failure
}

func (unavailableConnector) Driver() driver.Driver { return nil }

func TestTransactionStoreValidationAndBackendFailure(t *testing.T) {
	key := make([]byte, 32)
	if _, err := NewTransactionStore(nil, key); err == nil {
		t.Fatal("accepted a nil database")
	}
	failure := errors.New("test connection unavailable")
	db := sql.OpenDB(unavailableConnector{failure})
	defer db.Close()
	if _, err := NewTransactionStore(db, []byte("short")); err == nil {
		t.Fatal("accepted an invalid key")
	}
	store, err := NewTransactionStore(db, key)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := store.Take(t.Context(), "", "state"); got != nil || !errors.Is(err, storage.ErrLoginNotFound) {
		t.Fatalf("empty browser lookup = %v, %v", got, err)
	}
	if err := store.Save(t.Context(), "browser", nil); err == nil || errors.Is(err, failure) {
		t.Fatalf("invalid transaction reached the database: %v", err)
	}
	got, err := store.Take(t.Context(), "browser", "state")
	var backendErr *storage.StorageError
	if got != nil || !errors.As(err, &backendErr) || !errors.Is(err, failure) {
		t.Fatalf("connection failure = %v, %v", got, err)
	}
}
