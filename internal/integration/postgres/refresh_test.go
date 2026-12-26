package postgres_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apogeekit/airlock/storage"
	"github.com/apogeekit/airlock/storage/postgres"
	"github.com/lib/pq"
)

func TestConcurrentRefresh(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	original := s.login(t)
	original.AccessTokenExpiresAt = time.Now().Add(-time.Hour)
	if err := s.a.Save(ctx, s.id, original); err != nil {
		t.Fatal(err)
	}
	current, err := s.b.Get(ctx, s.id)
	if err != nil || !current.IsAccessTokenExpired(time.Now()) || !current.CanRefresh() {
		t.Fatalf("lost refreshable session at access token expiry: %v", err)
	}

	var calls atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 20 {
		wg.Go(func() {
			store := s.a
			if i%2 == 0 {
				store = s.b
			}
			<-start
			err := store.Refresh(ctx, s.id, current, func(_ context.Context, next *storage.Session) (*storage.Session, error) {
				calls.Add(1)
				next.AccessToken, next.RefreshToken = "rotated-access", "rotated-refresh"
				next.AccessTokenExpiresAt = time.Now().Add(time.Hour)
				return next, nil
			})
			if err != nil {
				t.Error(err)
			}
			got, err := store.Get(ctx, s.id)
			if err != nil || got.RefreshToken != "rotated-refresh" || got.AccessToken != "rotated-access" || !original.SameLogin(got) {
				t.Errorf("did not observe committed credentials: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("%d callbacks ran", calls.Load())
	}
	if err := s.a.Refresh(ctx, s.id, original, neverRefresh(t)); err != nil {
		t.Fatalf("late 401: %v", err)
	}
	if err := s.b.Save(ctx, s.id, original); !errors.Is(err, storage.ErrSessionChanged) {
		t.Fatalf("restored spent credentials: %v", err)
	}
}

func TestConcurrentRefreshFailure(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	original := s.save(t)
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			store := s.a
			if i%2 == 0 {
				store = s.b
			}
			err := store.Refresh(ctx, s.id, original, func(context.Context, *storage.Session) (*storage.Session, error) {
				return nil, errors.New("request not sent")
			})
			if err == nil {
				t.Error("reported success to a waiter after a failed refresh")
			}
		})
	}
	wg.Wait()
	if err := s.a.Refresh(ctx, s.id, original, func(_ context.Context, next *storage.Session) (*storage.Session, error) {
		next.AccessToken = "retry"
		return next, nil
	}); err != nil {
		t.Fatalf("definitive failure prevented a later retry: %v", err)
	}
}

func TestRefreshOutlivesCaller(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	s.db.SetMaxOpenConns(1)
	original := s.save(t)
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	started := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		finished <- s.a.Refresh(request, s.id, original, func(owner context.Context, next *storage.Session) (*storage.Session, error) {
			close(started)
			select {
			case <-owner.Done():
				return nil, owner.Err()
			case <-release:
			}
			if _, ok := owner.Deadline(); !ok || owner.Err() != nil {
				return nil, errors.New("refresh needs its own deadline")
			}
			next.RefreshToken = "rotated"
			return next, nil
		})
	}()
	select {
	case err := <-finished:
		t.Fatalf("refresh did not start: %v", err)
	case <-started:
	}
	cancel()
	if err := <-finished; !errors.Is(err, context.Canceled) {
		t.Fatalf("owner request: %v", err)
	}

	// The reservation must already be visible to another pool. Check the
	// login before joining it, even if the requesting client has a stale ID.
	if err := s.b.Refresh(ctx, s.id, s.login(t), neverRefresh(t)); !errors.Is(err, storage.ErrSessionChanged) {
		t.Fatalf("wrong login joined rotation: %v", err)
	}
	if err := s.b.Save(ctx, s.id, original); !errors.Is(err, storage.ErrSessionChanged) {
		t.Fatalf("Save cleared reservation: %v", err)
	}
	waiter, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	if err := s.b.Refresh(waiter, s.id, original, neverRefresh(t)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second waiter: %v", err)
	}
	// A one-connection pool can still perform a nonce write during refresh.
	if err := s.a.UpdatePDSNonce(ctx, s.id, original, "during"); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := s.b.Refresh(ctx, s.id, original, neverRefresh(t)); err != nil {
		t.Fatal(err)
	}
	got, err := s.b.Get(ctx, s.id)
	if err != nil || got.RefreshToken != "rotated" {
		t.Fatalf("canceled request discarded rotation: %v", err)
	}
}

func TestRefreshAndNonceWrites(t *testing.T) {
	for _, origin := range []string{pds, "https://AUTH.example:0443"} {
		t.Run(origin, func(t *testing.T) {
			ctx := t.Context()
			s := newSessions(t)
			original := s.login(t)
			original.AuthorizationContext.Identity.PDS = origin
			if err := s.a.Save(ctx, s.id, original); err != nil {
				t.Fatal(err)
			}
			err := s.a.Refresh(ctx, s.id, original, func(ctx context.Context, next *storage.Session) (*storage.Session, error) {
				next.AccessToken, next.RefreshToken = "next-access", "next-refresh"
				var wg sync.WaitGroup
				for i := range 8 {
					wg.Go(func() {
						if err := s.b.UpdatePDSNonce(ctx, s.id, original, fmt.Sprintf("pds-%d", i)); err != nil {
							t.Error(err)
						}
					})
				}
				wg.Wait()
				if err := s.b.UpdatePDSNonce(ctx, s.id, original, "last-pds"); err != nil {
					return nil, err
				}
				return next, next.DPoPNonces().Set(token, "last-token")
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := s.b.Get(ctx, s.id)
			if err != nil || got.RefreshToken != "next-refresh" {
				t.Fatalf("lost rotation: %v", err)
			}
			if nonce, _ := got.DPoPNonces().Get(token); nonce != "last-token" {
				t.Fatal("lost token response nonce")
			}
			if origin == pds {
				if nonce, _ := got.DPoPNonces().Get(pds); nonce != "last-pds" {
					t.Fatal("lost concurrent PDS response")
				}
			}
			if err := s.a.UpdatePDSNonce(ctx, s.id, original, "late"); err != nil {
				t.Fatal(err)
			}
			got, err = s.b.Get(ctx, s.id)
			if err != nil || got.AccessToken != "next-access" || got.RefreshToken != "next-refresh" {
				t.Fatalf("late write reverted credentials: %v", err)
			}
			if nonce, _ := got.DPoPNonces().Get(origin); nonce != "late" {
				t.Fatal("lost late PDS response")
			}
		})
	}
}

func TestRefreshSuperseded(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replace bool
		outcome error
	}{
		{"logout", false, nil},
		{"new login", true, nil},
		{"rejected old token", true, storage.ErrInvalidGrant},
		{"ambiguous old token", true, storage.ErrRefreshUncertain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			s := newSessions(t)
			original := s.save(t)
			replacement := s.login(t)
			err := s.a.Refresh(ctx, s.id, original, func(ctx context.Context, next *storage.Session) (*storage.Session, error) {
				if tc.replace {
					if err := s.b.Save(ctx, s.id, replacement); err != nil {
						return nil, err
					}
				} else if err := s.b.Delete(ctx, s.id); err != nil {
					return nil, err
				}
				next.RefreshToken = "obsolete"
				return next, tc.outcome
			})
			want := storage.ErrSessionNotFound
			if tc.replace {
				want = storage.ErrSessionChanged
			}
			if !errors.Is(err, want) {
				t.Fatalf("refresh: %v", err)
			}
			if err := s.a.UpdatePDSNonce(ctx, s.id, original, "late"); !errors.Is(err, want) {
				t.Fatalf("stale nonce write: %v", err)
			}
			got, err := s.b.Get(ctx, s.id)
			if tc.replace {
				if err != nil || !replacement.SameLogin(got) || got.RefreshToken != replacement.RefreshToken {
					t.Fatalf("damaged replacement login: %v", err)
				}
			} else if got != nil || !errors.Is(err, storage.ErrSessionNotFound) {
				t.Fatalf("session resurrected: %v", err)
			}
		})
	}
}

func TestRefreshOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name              string
		outcome, wantRead error
	}{
		{"no rotation", nil, nil},
		{"definitive failure", errors.New("not sent"), nil},
		{"invalid grant", fmt.Errorf("grant: %w", storage.ErrInvalidGrant), storage.ErrSessionNotFound},
		{"wrong subject", storage.ErrTokenSubjectMismatch, storage.ErrSessionNotFound},
		{"uncertain", fmt.Errorf("provider: %w", storage.ErrRefreshUncertain), storage.ErrRefreshUncertain},
		{"persistence failure", &storage.StorageError{Cause: errors.New("unavailable")}, storage.ErrRefreshUncertain},
		{"panic", nil, storage.ErrRefreshUncertain},
		{"invalid snapshot", nil, storage.ErrRefreshUncertain},
		{"different login", nil, storage.ErrRefreshUncertain},
		{"partial result", nil, storage.ErrRefreshUncertain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			s := newSessions(t)
			original := s.save(t)
			other := s.login(t)
			err := s.a.Refresh(ctx, s.id, original, func(_ context.Context, next *storage.Session) (*storage.Session, error) {
				next.RefreshToken = "discard"
				switch tc.name {
				case "panic":
					panic("interrupted")
				case "invalid snapshot":
					return &storage.Session{}, nil
				case "different login":
					return other, nil
				case "partial result":
					return next, errors.New("incomplete response")
				}
				return nil, tc.outcome
			})
			if tc.outcome == nil && tc.wantRead != nil {
				if !errors.Is(err, storage.ErrRefreshUncertain) {
					t.Fatalf("unsafe outcome: %v", err)
				}
			} else if !errors.Is(err, tc.outcome) {
				t.Fatalf("callback outcome: %v", err)
			}
			got, err := s.b.Get(ctx, s.id)
			if !errors.Is(err, tc.wantRead) {
				t.Fatalf("read after refresh: %v", err)
			}
			if tc.wantRead == nil {
				if got.RefreshToken != original.RefreshToken {
					t.Fatal("committed a failed or no-op refresh")
				}
				return
			}
			if got != nil {
				t.Fatal("exposed invalid credentials")
			}
			if err := s.b.Refresh(ctx, s.id, original, neverRefresh(t)); !errors.Is(err, tc.wantRead) {
				t.Fatalf("retry: %v", err)
			}
			if err := s.b.UpdatePDSNonce(ctx, s.id, original, "late"); !errors.Is(err, tc.wantRead) {
				t.Fatalf("late nonce: %v", err)
			}
			if tc.wantRead == storage.ErrRefreshUncertain {
				if err := s.a.Save(ctx, s.id, original); !errors.Is(err, storage.ErrSessionChanged) {
					t.Fatalf("restored an uncertain grant: %v", err)
				}
				s.save(t)
			}
		})
	}
}

func TestLostRefreshOwner(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	original := s.save(t)
	ownerDB := openDB(t)
	owner, err := postgres.NewSessionStore(ownerDB, s.key)
	if err != nil {
		t.Fatal(err)
	}
	err = owner.Refresh(ctx, s.id, original, func(_ context.Context, next *storage.Session) (*storage.Session, error) {
		// Simulate losing access to PostgreSQL after the token was spent.
		next.RefreshToken = "cannot-commit"
		return next, ownerDB.Close()
	})
	var backend *storage.StorageError
	if !errors.Is(err, storage.ErrRefreshUncertain) || !errors.As(err, &backend) {
		t.Fatalf("commit failure: %v", err)
	}
	waiter, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if got, err := s.b.Get(waiter, s.id); got != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("exposed reserved credentials: %v", err)
	}
	// Advance the stored deadline instead of waiting for a worker timeout.
	digest := sha256.Sum256([]byte(s.id))
	if _, err := s.db.ExecContext(ctx, `
UPDATE airlock_sessions SET refresh_until = clock_timestamp() - interval '1 second'
WHERE session_digest = $1 AND refresh_until IS NOT NULL`, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.a.Get(ctx, s.id); !errors.Is(err, storage.ErrRefreshUncertain) {
		t.Fatalf("abandoned reservation: %v", err)
	}
	if err := s.b.Refresh(ctx, s.id, original, neverRefresh(t)); !errors.Is(err, storage.ErrRefreshUncertain) {
		t.Fatalf("replayed abandoned reservation: %v", err)
	}
}

// Drop the acknowledgement of the second real COMMIT (the rotation, after
// the reservation). The caller cannot tell whether the write took effect.
type lostAckConnector struct{ driver.Connector }
type lostAckConn struct {
	driver.Conn
	begins int
}
type lostAckTx struct{ driver.Tx }

func (c lostAckConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &lostAckConn{Conn: conn}, nil
}

func (c *lostAckConn) Begin() (driver.Tx, error) {
	tx, err := c.Conn.Begin()
	c.begins++
	if err == nil && c.begins == 2 {
		return lostAckTx{tx}, nil
	}
	return tx, err
}

func (tx lostAckTx) Commit() error {
	if err := tx.Tx.Commit(); err != nil {
		return err
	}
	return errors.New("lost commit acknowledgement")
}

func TestLostCommitAcknowledgement(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	original := s.save(t)
	connector, err := pq.NewConnector(os.Getenv("AIRLOCK_TEST_POSTGRES_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(lostAckConnector{connector})
	defer db.Close()
	db.SetMaxOpenConns(1)
	owner, err := postgres.NewSessionStore(db, s.key)
	if err != nil {
		t.Fatal(err)
	}
	err = owner.Refresh(ctx, s.id, original, func(_ context.Context, next *storage.Session) (*storage.Session, error) {
		next.AccessToken, next.RefreshToken = "new-access", "new-refresh"
		return next, nil
	})
	var backend *storage.StorageError
	if !errors.Is(err, storage.ErrRefreshUncertain) || !errors.As(err, &backend) {
		t.Fatalf("ambiguous commit: %v", err)
	}
	got, err := s.b.Get(ctx, s.id)
	if err != nil || got.RefreshToken != "new-refresh" {
		t.Fatalf("lost committed rotation: %v", err)
	}
	if err := s.a.Refresh(ctx, s.id, original, neverRefresh(t)); err != nil {
		t.Fatalf("replayed a spent token: %v", err)
	}
}
