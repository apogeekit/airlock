package postgres

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	"github.com/apogeekit/airlock/storage"
)

// SessionStore shares encrypted authenticated sessions across processes.
// Apply sessions.sql before using it. Access token expiry does not delete a login.
type SessionStore struct {
	db     *sql.DB
	cipher *storage.SessionCipher
}

var (
	_ storage.RefreshableSessionStore = (*SessionStore)(nil)
	_ storage.PDSNonceStore           = (*SessionStore)(nil)
)

// NewSessionStore uses the application's PostgreSQL pool and a dedicated
// session encryption key. The caller manages the pool, schema and retention.
func NewSessionStore(db *sql.DB, key []byte) (*SessionStore, error) {
	if db == nil {
		return nil, errors.New("postgres session store requires a database")
	}
	cipher, err := storage.NewSessionCipher(key)
	if err != nil {
		return nil, err
	}
	return &SessionStore{db: db, cipher: cipher}, nil
}

type sessionRow struct {
	session                  *storage.Session
	revision                 string
	pending, blocked, failed bool
}

const selectSession = `
SELECT ciphertext, revision::text, refresh_until IS NOT NULL,
       COALESCE(refresh_until <= clock_timestamp(), false), refresh_failed
FROM airlock_sessions WHERE session_digest = $1`

func (s *SessionStore) read(id string, row *sql.Row) (*sessionRow, error) {
	var r sessionRow
	var sealed []byte
	err := row.Scan(&sealed, &r.revision, &r.pending, &r.blocked, &r.failed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, storage.ErrSessionNotFound
	}
	if err != nil {
		return nil, &storage.StorageError{Cause: err}
	}
	r.session, err = s.cipher.Open(id, sealed)
	if err != nil {
		return nil, &storage.StorageError{Cause: err}
	}
	return &r, nil
}

// Lock only for a local read-modify-write. No connection or lock is held
// while calling a provider or waiting for another instance to finish.
func (s *SessionStore) withSession(ctx context.Context, id string, update func(*sql.Tx, *sessionRow) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return &storage.StorageError{Cause: err}
	}
	defer tx.Rollback()
	key := sha256.Sum256([]byte(id))
	r, err := s.read(id, tx.QueryRowContext(ctx, selectSession+" FOR UPDATE", key[:]))
	if err != nil {
		return err
	}
	if err := update(tx, r); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return &storage.StorageError{Cause: err}
	}
	return nil
}

func affected(result sql.Result, err error) error {
	if err != nil {
		return &storage.StorageError{Cause: err}
	}
	n, err := result.RowsAffected()
	if err != nil {
		return &storage.StorageError{Cause: err}
	}
	if n == 0 {
		return storage.ErrSessionNotFound
	}
	return nil
}

// Save creates or replaces a login. Repeating an idle login's Save with
// unchanged credentials is a no-op. Use UpdatePDSNonce for nonce writes.
func (s *SessionStore) Save(ctx context.Context, id string, session *storage.Session) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sealed, err := s.cipher.Seal(id, session)
	if err != nil {
		return err
	}
	key := sha256.Sum256([]byte(id))
	result, err := s.db.ExecContext(ctx, `
INSERT INTO airlock_sessions (session_digest, ciphertext) VALUES ($1, $2)
ON CONFLICT (session_digest) DO NOTHING`, key[:], sealed)
	if err != nil {
		return &storage.StorageError{Cause: err}
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return &storage.StorageError{Cause: err}
	}
	if inserted != 0 {
		return nil
	}
	return s.withSession(ctx, id, func(tx *sql.Tx, r *sessionRow) error {
		if session.SameLogin(r.session) {
			if r.pending || !sameCredentials(session, r.session) {
				return storage.ErrSessionChanged
			}
			// A stale snapshot must not revert an intervening nonce write.
			return nil
		}
		return affected(tx.ExecContext(ctx, `
UPDATE airlock_sessions SET ciphertext = $2, revision = gen_random_uuid(),
    refresh_until = NULL, refresh_failed = false, created_at = clock_timestamp()
WHERE session_digest = $1`, key[:], sealed))
	})
}

func sameCredentials(a, b *storage.Session) bool {
	return a.AccessToken == b.AccessToken && a.RefreshToken == b.RefreshToken &&
		a.AccessTokenExpiresAt.Equal(b.AccessTokenExpiresAt) &&
		a.AccessTokenLifetime == b.AccessTokenLifetime && a.Scope == b.Scope
}

// Get returns an independent snapshot. Wait out a pending reservation so
// readers cannot see credentials the authorization server may have spent.
func (s *SessionStore) Get(ctx context.Context, id string) (*storage.Session, error) {
	return s.wait(ctx, id, nil)
}

func (s *SessionStore) wait(ctx context.Context, id string, expected *storage.Session) (*storage.Session, error) {
	key := sha256.Sum256([]byte(id))
	for delay := 20 * time.Millisecond; ; delay = min(2*delay, 250*time.Millisecond) {
		r, err := s.read(id, s.db.QueryRowContext(ctx, selectSession, key[:]))
		if err != nil {
			return nil, err
		}
		if expected != nil && !expected.SameLogin(r.session) {
			return nil, storage.ErrSessionChanged
		}
		if r.blocked {
			return nil, storage.ErrRefreshUncertain
		}
		if !r.pending {
			if expected != nil && r.failed {
				return nil, errors.New("concurrent session refresh failed")
			}
			return r.session, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
}

// Delete removes only this ID, including any outstanding reservation.
func (s *SessionStore) Delete(ctx context.Context, id string) error {
	key := sha256.Sum256([]byte(id))
	return affected(s.db.ExecContext(ctx, "DELETE FROM airlock_sessions WHERE session_digest = $1", key[:]))
}

// UpdatePDSNonce updates the current login without changing its revision.
// A response from before a rotation must not restore old credentials.
func (s *SessionStore) UpdatePDSNonce(ctx context.Context, id string, expected *storage.Session, nonce string) error {
	return s.withSession(ctx, id, func(tx *sql.Tx, r *sessionRow) error {
		pds := r.session.AuthorizationContext.Identity.PDS
		if !expected.SameLogin(r.session) || expected.AuthorizationContext.Identity.PDS != pds {
			return storage.ErrSessionChanged
		}
		if r.blocked {
			return storage.ErrRefreshUncertain
		}
		if err := r.session.DPoPNonces().Set(pds, nonce); err != nil {
			return err
		}
		sealed, err := s.cipher.Seal(id, r.session)
		if err != nil {
			return &storage.StorageError{Cause: err}
		}
		key := sha256.Sum256([]byte(id))
		return affected(tx.ExecContext(ctx, "UPDATE airlock_sessions SET ciphertext = $2 WHERE session_digest = $1", key[:], sealed))
	})
}
