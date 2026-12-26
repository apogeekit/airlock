package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/apogeekit/airlock"
	"github.com/apogeekit/airlock/storage"
	"github.com/apogeekit/airlock/storage/postgres"
)

type sessionMetadata struct {
	version          int32
	created, updated time.Time
	expires          sql.NullTime
	ciphertext       []byte
	revision         string
}

func (s *sessions) metadata(t *testing.T) sessionMetadata {
	t.Helper()
	var m sessionMetadata
	digest := sha256.Sum256([]byte(s.id))
	err := s.db.QueryRowContext(t.Context(), `
SELECT key_version, created_at, updated_at, expires_at, ciphertext, revision::text
FROM airlock_sessions WHERE session_digest = $1`, digest[:]).Scan(
		&m.version, &m.created, &m.updated, &m.expires, &m.ciphertext, &m.revision)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func configured(t *testing.T, keys map[int32][]byte, active int32, age time.Duration) *postgres.SessionStore {
	t.Helper()
	store, err := postgres.NewSessionStoreWithConfig(openDB(t), postgres.SessionStoreConfig{
		Keys: keys, ActiveKeyVersion: active, MaxAge: age,
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestSessionKeyRotation(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	original := s.save(t)
	before := s.metadata(t)
	if before.version != 1 || before.expires.Valid || !before.created.Equal(before.updated) {
		t.Fatal("unexpected default session metadata")
	}

	key := make([]byte, 32)
	rand.Read(key)
	onlyNew := configured(t, map[int32][]byte{2: key}, 2, 0)
	var backend *storage.StorageError
	if got, err := onlyNew.Get(ctx, s.id); got != nil || !errors.As(err, &backend) {
		t.Fatalf("missing old key: %v", err)
	}
	keys := map[int32][]byte{1: bytes.Clone(s.key), 2: bytes.Clone(key)}
	reader := configured(t, keys, 2, time.Hour)
	// A caller can clear its key material after constructing the store.
	clear(keys[1])
	clear(keys[2])
	clear(keys)
	cfg := airlock.Config{BaseURL: baseURL, SigningKey: s.signingKey, Stores: airlock.MemoryStores()}
	cfg.Stores.Sessions = reader
	client, err := airlock.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if account, err := client.GetSession(ctx, s.id); err != nil || account.DID != original.AuthorizationContext.Identity.DID {
		t.Fatalf("client read during rotation: %v", err)
	}
	after := s.metadata(t)
	if after.version != 2 || bytes.Equal(before.ciphertext, after.ciphertext) ||
		!after.created.Equal(before.created) || !after.updated.After(before.updated) ||
		after.expires.Valid || after.revision != before.revision {
		t.Fatal("key upgrade changed session lifetime or refresh revision")
	}
	if got, err := onlyNew.Get(ctx, s.id); err != nil || !original.SameLogin(got) {
		t.Fatalf("could not retire the original key: %v", err)
	}
	if got, err := s.a.Get(ctx, s.id); got != nil || !errors.As(err, &backend) {
		t.Fatalf("old key read upgraded record: %v", err)
	}
	if m := s.metadata(t); !m.updated.Equal(after.updated) {
		t.Fatal("ordinary reads changed the update time")
	}
}

func TestMixedKeyVersionsDuringRefresh(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	keys := map[int32][]byte{1: s.key, 2: make([]byte, 32)}
	rand.Read(keys[2])
	old := configured(t, keys, 1, time.Hour)
	newer := configured(t, keys, 2, 0)
	original := s.login(t)
	if err := old.Save(ctx, s.id, original); err != nil {
		t.Fatal(err)
	}
	before := s.metadata(t)
	if !before.expires.Valid || before.expires.Time.Sub(before.created) != time.Hour {
		t.Fatal("incorrect absolute deadline")
	}
	err := old.Refresh(ctx, s.id, original, func(ctx context.Context, next *storage.Session) (*storage.Session, error) {
		if err := newer.UpdatePDSNonce(ctx, s.id, original, "during"); err != nil {
			return nil, err
		}
		if err := old.UpdatePDSNonce(ctx, s.id, original, "latest"); err != nil {
			return nil, err
		}
		next.RefreshToken = "rotated"
		return next, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	after := s.metadata(t)
	if after.version != 2 || !after.expires.Time.Equal(before.expires.Time) || !after.created.Equal(before.created) ||
		!after.updated.After(before.updated) || before.revision == after.revision {
		t.Fatal("older writer downgraded key or extended lifetime")
	}
	onlyNew := configured(t, map[int32][]byte{2: keys[2]}, 2, 0)
	got, err := onlyNew.Get(ctx, s.id)
	if err != nil || got.RefreshToken != "rotated" {
		t.Fatalf("lost rotation: %v", err)
	}
	if nonce, _ := got.DPoPNonces().Get(pds); nonce != "latest" {
		t.Fatal("lost concurrent nonce")
	}
	replacement := s.login(t)
	if err := old.Save(ctx, s.id, replacement); err != nil {
		t.Fatal(err)
	}
	if got, err := onlyNew.Get(ctx, s.id); err != nil || !replacement.SameLogin(got) {
		t.Fatalf("replacement downgraded the key: %v", err)
	}
}

func TestConcurrentKeyUpgradeAndNonce(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	original := s.save(t)
	keys := map[int32][]byte{1: s.key, 2: make([]byte, 32)}
	rand.Read(keys[2])
	reader := configured(t, keys, 2, 0)
	writer := configured(t, keys, 1, 0)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if _, err := reader.Get(ctx, s.id); err != nil {
				t.Error(err)
			}
		})
	}
	if err := writer.UpdatePDSNonce(ctx, s.id, original, "latest"); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	got, err := reader.Get(ctx, s.id)
	if err != nil || !original.SameLogin(got) {
		t.Fatalf("lost login: %v", err)
	}
	if nonce, _ := got.DPoPNonces().Get(pds); nonce != "latest" {
		t.Fatal("key upgrade reverted nonce")
	}
}

func TestSessionLifetimeRollout(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	limited := configured(t, map[int32][]byte{1: s.key}, 1, time.Hour)

	// A writer with the default MaxAge completes a login during rollout.
	original := s.save(t)
	err := limited.Refresh(ctx, s.id, original, func(_ context.Context, next *storage.Session) (*storage.Session, error) {
		next.RefreshToken = "rotated"
		return next, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.b.Get(ctx, s.id); err != nil || got.RefreshToken != "rotated" {
		t.Fatalf("refresh did not persist the rotated token: %v", err)
	}
	if s.metadata(t).expires.Valid {
		t.Fatal("refresh retroactively imposed a deadline")
	}

	if err := limited.Save(ctx, s.id, s.login(t)); err != nil {
		t.Fatal(err)
	}
	if m := s.metadata(t); !m.expires.Valid || m.expires.Time.Sub(m.created) != time.Hour {
		t.Fatal("replacement login did not adopt the new lifetime")
	}
}

func TestAbsoluteExpiry(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	store := configured(t, map[int32][]byte{1: s.key}, 1, 24*time.Hour)
	original := s.login(t)
	if err := store.Save(ctx, s.id, original); err != nil {
		t.Fatal(err)
	}
	before := s.metadata(t)
	if err := store.Save(ctx, s.id, original); err != nil {
		t.Fatal(err)
	}
	if after := s.metadata(t); !after.updated.Equal(before.updated) || !after.expires.Time.Equal(before.expires.Time) {
		t.Fatal("repeated save extended session")
	}

	// Move the database deadline across the in-flight refresh. No sleeps
	// and no reliance on the client and server clocks being synchronized.
	digest := sha256.Sum256([]byte(s.id))
	t.Cleanup(func() {
		s.db.Exec("DELETE FROM airlock_sessions WHERE session_digest = $1", digest[:])
	})
	err := store.Refresh(ctx, s.id, original, func(ctx context.Context, next *storage.Session) (*storage.Session, error) {
		_, err := s.db.ExecContext(ctx, "UPDATE airlock_sessions SET expires_at = clock_timestamp() WHERE session_digest = $1", digest[:])
		next.RefreshToken = "late"
		return next, err
	})
	if !errors.Is(err, storage.ErrSessionNotFound) {
		t.Fatalf("late refresh: %v", err)
	}
	if after := s.metadata(t); !bytes.Equal(before.ciphertext, after.ciphertext) {
		t.Fatal("expired refresh committed")
	}
	got, readErr := s.b.Get(ctx, s.id)
	if got != nil {
		t.Fatal("returned expired session")
	}
	for _, err := range []error{readErr, s.b.UpdatePDSNonce(ctx, s.id, original, "late"),
		s.b.Refresh(ctx, s.id, original, neverRefresh(t)), s.a.Save(ctx, s.id, original)} {
		if !errors.Is(err, storage.ErrSessionNotFound) {
			t.Fatalf("expired session: %v", err)
		}
	}
	cfg := airlock.Config{BaseURL: baseURL, SigningKey: s.signingKey, Stores: airlock.MemoryStores()}
	cfg.Stores.Sessions = store
	client, err := airlock.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetSession(ctx, s.id); !errors.Is(err, airlock.ErrReauthenticationRequired) {
		t.Fatalf("client did not require a new login: %v", err)
	}
	// Cleanup discards credentials but must not allow a late Save to
	// reinsert this login and potentially spent token.
	if _, err := s.db.ExecContext(ctx, `
UPDATE airlock_sessions SET ciphertext = ''::bytea, updated_at = clock_timestamp()
WHERE session_digest = $1 AND expires_at <= CURRENT_TIMESTAMP AND octet_length(ciphertext) > 0`, digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(ctx, s.id); !errors.Is(err, storage.ErrSessionNotFound) {
		t.Fatalf("expired logout: %v", err)
	}
	if err := store.Save(ctx, s.id, original); !errors.Is(err, storage.ErrSessionNotFound) {
		t.Fatalf("late save after cleanup: %v", err)
	}
	if m := s.metadata(t); len(m.ciphertext) != 0 {
		t.Fatal("cleanup left credentials behind")
	}
	// A fresh login receives its own ID and lifetime.
	freshID := rand.Text()
	if err := store.Save(ctx, freshID, s.login(t)); err != nil {
		t.Fatal(err)
	}
	defer store.Delete(ctx, freshID)
	if _, err := s.b.Get(ctx, freshID); err != nil {
		t.Fatalf("new login: %v", err)
	}
}

func TestUpgradeSessionSchema(t *testing.T) {
	ctx := t.Context()
	tx, err := openDB(t).BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// Shadow the installed table on this connection only.
	_, err = tx.ExecContext(ctx, `
CREATE TEMP TABLE airlock_sessions (
    session_digest bytea PRIMARY KEY, ciphertext bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    refresh_failed boolean NOT NULL DEFAULT false, refresh_until timestamptz
);
SET LOCAL search_path = pg_temp;
INSERT INTO airlock_sessions (session_digest, ciphertext, refresh_until)
VALUES ('legacy', 'sealed', '-infinity');`)
	if err != nil {
		t.Fatal(err)
	}
	migration, err := os.ReadFile("../../../storage/postgres/sessions.sql")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := tx.ExecContext(ctx, string(migration)); err != nil {
			t.Fatal(err)
		}
	}
	var intact bool
	err = tx.QueryRowContext(ctx, `
SELECT key_version = 1 AND expires_at IS NULL AND updated_at >= created_at
    AND ciphertext = 'sealed' AND refresh_until = '-infinity'
FROM airlock_sessions WHERE session_digest = 'legacy'`).Scan(&intact)
	if err != nil || !intact {
		t.Fatalf("upgrade changed existing record: %v", err)
	}
}

func TestLateRefreshSkipsLaterReservation(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	original := s.save(t)
	if err := s.a.Refresh(ctx, s.id, original, func(_ context.Context, next *storage.Session) (*storage.Session, error) {
		next.AccessToken, next.RefreshToken = "rotated", "replacement"
		return next, nil
	}); err != nil {
		t.Fatal(err)
	}
	current, err := s.b.Get(ctx, s.id)
	if err != nil {
		t.Fatal(err)
	}
	err = s.a.Refresh(ctx, s.id, current, func(ctx context.Context, _ *storage.Session) (*storage.Session, error) {
		late, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if err := s.b.Refresh(late, s.id, original, neverRefresh(t)); err != nil {
			t.Errorf("late rejection joined a newer reservation: %v", err)
		}
		return nil, storage.ErrRefreshUncertain
	})
	if !errors.Is(err, storage.ErrRefreshUncertain) {
		t.Fatalf("current refresh: %v", err)
	}
	if err := s.b.Refresh(ctx, s.id, original, neverRefresh(t)); err != nil {
		t.Fatalf("inherited a newer reservation's error: %v", err)
	}
	if got, err := s.b.Get(ctx, s.id); got != nil || !errors.Is(err, storage.ErrRefreshUncertain) {
		t.Fatalf("exposed the uncertain session: %v", err)
	}
}
