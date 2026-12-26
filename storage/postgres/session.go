package postgres

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	"github.com/apogeekit/airlock/internal/model"
	"github.com/apogeekit/airlock/storage"
)

// SessionStore shares encrypted authenticated sessions across processes.
// Apply sessions.sql before using it. Access token expiry does not delete a login.
type SessionStore struct {
	db      *sql.DB
	ciphers map[int32]*storage.SessionCipher
	active  int32
	maxAge  time.Duration
}

var (
	_ storage.RefreshableSessionStore = (*SessionStore)(nil)
	_ storage.PDSNonceStore           = (*SessionStore)(nil)
)

type sessionRow struct {
	session                  *storage.Session
	sealed                   []byte
	keyVersion               int32
	revision                 string
	pending, blocked, failed bool
}

const liveSession = "(expires_at IS NULL OR expires_at > clock_timestamp())"

const selectSession = `
SELECT ciphertext, key_version, revision::text, refresh_until IS NOT NULL,
       COALESCE(refresh_until <= clock_timestamp(), false), refresh_failed
FROM airlock_sessions WHERE session_digest = $1 AND ` + liveSession

func (s *SessionStore) read(id string, row *sql.Row) (*sessionRow, error) {
	var r sessionRow
	err := row.Scan(&r.sealed, &r.keyVersion, &r.revision, &r.pending, &r.blocked, &r.failed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, storage.ErrSessionNotFound
	}
	if err != nil {
		return nil, &storage.StorageError{Cause: err}
	}
	cipher := s.ciphers[r.keyVersion]
	if cipher == nil {
		return nil, &storage.StorageError{Cause: errors.New("unknown session key version")}
	}
	r.session, err = cipher.Open(id, r.sealed)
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
// An expired ID is retired. A new login must use a fresh ID.
func (s *SessionStore) Save(ctx context.Context, id string, session *storage.Session) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sealed, err := s.ciphers[s.active].Seal(id, session)
	if err != nil {
		return err
	}
	key := sha256.Sum256([]byte(id))
	result, err := s.db.ExecContext(ctx, `
INSERT INTO airlock_sessions (session_digest, ciphertext, key_version, created_at, updated_at, expires_at)
VALUES ($1, $2, $3, statement_timestamp(), statement_timestamp(),
        statement_timestamp() + NULLIF($4::bigint, 0) * interval '1 microsecond')
ON CONFLICT (session_digest) DO NOTHING`, key[:], sealed, s.active, s.maxAge.Microseconds())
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
		// During a rolling deployment, another writer may have already
		// upgraded this ID. Keep its higher version even on replacement.
		version := max(s.active, r.keyVersion)
		if version != s.active {
			sealed, err = s.ciphers[version].Seal(id, session)
			if err != nil {
				return err
			}
		}
		return affected(tx.ExecContext(ctx, `
UPDATE airlock_sessions SET ciphertext = $2, key_version = $3, revision = gen_random_uuid(),
    refresh_until = NULL, refresh_failed = false, created_at = statement_timestamp(),
    updated_at = statement_timestamp(),
    expires_at = statement_timestamp() + NULLIF($4::bigint, 0) * interval '1 microsecond'
WHERE session_digest = $1 AND `+liveSession, key[:], sealed, version, s.maxAge.Microseconds()))
	})
}

func sameTokens(a, b *storage.Session) bool {
	return a.AccessToken == b.AccessToken && a.RefreshToken == b.RefreshToken
}

func sameCredentials(a, b *storage.Session) bool {
	return sameTokens(a, b) &&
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
		if expected != nil {
			// Refresh waits for an outcome only. Never hand out a snapshot
			// carrying a later reservation's potentially spent credentials.
			if done, err := r.refreshResult(expected); done {
				return nil, err
			}
		} else if r.blocked {
			return nil, storage.ErrRefreshUncertain
		} else if !r.pending {
			if r.keyVersion < s.active {
				err := s.reencrypt(ctx, id, r)
				if err == storage.ErrSessionNotFound {
					continue // A concurrent write won. Recheck the latest row.
				}
				if err != nil {
					return nil, err
				}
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

// A waiter may miss a successful rotation and observe a later reservation.
// Only apply pending and failure states to the tokens it tried to refresh.
func (r *sessionRow) refreshResult(expected *storage.Session) (done bool, err error) {
	switch {
	case !sameTokens(expected, r.session):
		return true, nil
	case r.blocked:
		return true, storage.ErrRefreshUncertain
	case r.pending:
		return false, nil
	case !r.failed:
		return true, nil
	case !r.session.CanRefresh() && r.session.IsAccessTokenExpired(time.Now()):
		return true, model.ErrSessionExpired
	default:
		return true, errors.New("concurrent session refresh failed")
	}
}

// Nonce writes preserve the revision, so compare the ciphertext as well.
// Never modify a reserved session or recreate one after logout.
func (s *SessionStore) reencrypt(ctx context.Context, id string, r *sessionRow) error {
	sealed, err := s.ciphers[s.active].Seal(id, r.session)
	if err != nil {
		return &storage.StorageError{Cause: err}
	}
	key := sha256.Sum256([]byte(id))
	return affected(s.db.ExecContext(ctx, `
UPDATE airlock_sessions SET ciphertext = $2, key_version = $3, updated_at = clock_timestamp()
WHERE session_digest = $1 AND revision = $4 AND key_version = $5 AND ciphertext = $6
  AND refresh_until IS NULL AND `+liveSession, key[:], sealed, s.active, r.revision, r.keyVersion, r.sealed))
}

// Delete removes a live login and its reservation. Expired IDs remain
// unavailable, including to a delayed Save after credential cleanup.
func (s *SessionStore) Delete(ctx context.Context, id string) error {
	key := sha256.Sum256([]byte(id))
	return affected(s.db.ExecContext(ctx, "DELETE FROM airlock_sessions WHERE session_digest = $1 AND "+liveSession, key[:]))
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
		version := max(s.active, r.keyVersion)
		sealed, err := s.ciphers[version].Seal(id, r.session)
		if err != nil {
			return &storage.StorageError{Cause: err}
		}
		key := sha256.Sum256([]byte(id))
		return affected(tx.ExecContext(ctx, `
UPDATE airlock_sessions SET ciphertext = $2, key_version = $3, updated_at = clock_timestamp()
WHERE session_digest = $1 AND `+liveSession, key[:], sealed, version))
	})
}
