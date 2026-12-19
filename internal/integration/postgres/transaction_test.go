package postgres_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apogeekit/airlock/internal/model"
	"github.com/apogeekit/airlock/storage"
	"github.com/apogeekit/airlock/storage/postgres"
	_ "github.com/lib/pq"
)

func TestPendingLogins(t *testing.T) {
	dsn := os.Getenv("AIRLOCK_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set AIRLOCK_TEST_POSTGRES_DSN to a disposable database with storage/postgres/schema.sql applied")
	}
	ctx := t.Context()
	open := func() *sql.DB {
		db, err := sql.Open("postgres", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	dbA, dbB := open(), open()
	key := make([]byte, 32)
	rand.Read(key)
	a, err := postgres.NewTransactionStore(dbA, key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := postgres.NewTransactionStore(dbB, key)
	if err != nil {
		t.Fatal(err)
	}

	tx, err := model.NewAuthorizationTransaction(
		&model.AuthorizationContext{
			Identity:            model.Identity{DID: "did:web:example.com", PDS: "https://pds.example"},
			AuthorizationServer: model.AuthorizationServerMetadata{Issuer: "https://issuer.example", TokenEndpoint: "https://issuer.example/token"},
		},
		&model.ClientMetadata{ClientID: "https://client.example/metadata", RedirectURIs: []string{"https://client.example/callback"}, Scope: "atproto", JWKS: model.JWKS{Keys: []model.JWK{{Kid: "verified-key"}}}},
		"atproto",
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.DPoPNonces().Set("https://issuer.example/token", "record-nonce"); err != nil {
		t.Fatal(err)
	}
	if err := a.Save(ctx, "browser-A", tx); err != nil {
		t.Fatal(err)
	}
	checkRecord(t, dbB, tx)
	for _, other := range []string{"browser-A", "browser-B"} {
		if err := b.Save(ctx, other, tx); !errors.Is(err, storage.ErrDuplicateState) {
			t.Fatalf("duplicate save: %v", err)
		}
		if got, err := b.Take(ctx, other, "missing"); got != nil || !errors.Is(err, storage.ErrLoginNotFound) {
			t.Fatalf("missing take: %v", err)
		}
	}
	if got, err := b.Take(ctx, "browser-B", tx.State); got != nil || !errors.Is(err, storage.ErrLoginNotFound) {
		t.Fatalf("mismatched take: %v", err)
	}
	var success atomic.Int32
	launch := make(chan struct{})
	var done sync.WaitGroup
	for i := range 32 {
		done.Go(func() {
			<-launch
			store := a
			if i%2 == 0 {
				store = b
			}
			got, err := store.Take(ctx, "browser-A", tx.State)
			if err == nil {
				if got == nil || !got.DPoPKey().Equal(tx.DPoPKey()) || got.PKCE != tx.PKCE || !got.ExpiresAt.Equal(tx.ExpiresAt) {
					t.Error("winner did not restore pending login")
				} else if nonce, err := got.DPoPNonces().Get("https://issuer.example/token"); err != nil || nonce != "record-nonce" {
					t.Error("winner did not restore nonce")
				}
				success.Add(1)
			} else if got != nil || !errors.Is(err, storage.ErrLoginNotFound) {
				t.Errorf("concurrent take: %v", err)
			}
		})
	}
	close(launch)
	done.Wait()
	if success.Load() != 1 {
		t.Fatalf("expected one winning take, got %d", success.Load())
	}
	originalState := tx.State
	tx.State += "-expiry"
	tx.ExpiresAt = time.Now().Add(time.Second)
	if err := a.Save(ctx, "browser-A", tx); err != nil {
		t.Fatal(err)
	}
	tx.State = originalState
	if err := a.Save(ctx, "browser-A", tx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(tx.ExpiresAt) + 20*time.Millisecond)
	if got, err := b.Take(ctx, "browser-A", tx.State); got != nil || !errors.Is(err, storage.ErrLoginNotFound) {
		t.Fatalf("expired take: %v", err)
	}
	if err := b.Save(ctx, "browser-A", tx); !errors.Is(err, storage.ErrLoginNotFound) {
		t.Fatalf("expired save: %v", err)
	}
	tx.State += "-expiry"
	tx.ExpiresAt = time.Now().Add(time.Minute)
	if err := b.Save(ctx, "browser-B", tx); err != nil {
		t.Fatalf("replacing expired state: %v", err)
	}
	if got, err := a.Take(ctx, "browser-A", tx.State); got != nil || !errors.Is(err, storage.ErrLoginNotFound) {
		t.Fatalf("expired owner's lookup of replacement: %v", err)
	}
	if got, err := a.Take(ctx, "browser-B", tx.State); got == nil || err != nil {
		t.Fatalf("replacement lookup: %v", err)
	}
}

// Check database contents independently of the adapter.
func checkRecord(t *testing.T, db *sql.DB, tx *model.AuthorizationTransaction) {
	t.Helper()
	var digest, ciphertext []byte
	state := sha256.Sum256([]byte(tx.State))
	err := db.QueryRowContext(t.Context(), `SELECT browser_digest, ciphertext
		FROM airlock_pending_logins WHERE state_digest = $1`, state[:]).Scan(&digest, &ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	browser := sha256.Sum256([]byte("browser-A"))
	if !bytes.Equal(digest, browser[:]) || bytes.Contains(ciphertext, []byte(tx.PKCE.Verifier)) ||
		bytes.Contains(ciphertext, []byte("record-nonce")) {
		t.Fatal("unexpected login storage format")
	}
}
