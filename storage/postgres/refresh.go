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

const (
	refreshTimeout = 30 * time.Second
	commitTimeout  = 5 * time.Second
)

// Refresh commits a unique reservation before handing a snapshot to refresh.
// Cancellation stops this caller's wait, never the owner's rotation.
func (s *SessionStore) Refresh(ctx context.Context, id string, expected *storage.Session, refresh storage.RefreshFunc) error {
	if refresh == nil {
		return errors.New("refresh session: callback is required")
	}
	key := sha256.Sum256([]byte(id))
	var current *storage.Session
	var revision string
	var pending bool
	err := s.withSession(ctx, id, func(tx *sql.Tx, r *sessionRow) error {
		if !expected.SameLogin(r.session) {
			return storage.ErrSessionChanged
		}
		if !sameTokens(r.session, expected) {
			return nil
		}
		if r.blocked {
			return storage.ErrRefreshUncertain
		}
		if r.pending {
			pending = true
			return nil
		}
		current = r.session
		err := tx.QueryRowContext(ctx, `
UPDATE airlock_sessions SET revision = gen_random_uuid(), refresh_failed = false,
    updated_at = clock_timestamp(), refresh_until = clock_timestamp() + $2 * interval '1 second'
WHERE session_digest = $1 AND `+liveSession+` RETURNING revision::text`,
			key[:], (refreshTimeout + commitTimeout).Seconds()).Scan(&revision)
		if errors.Is(err, sql.ErrNoRows) {
			return storage.ErrSessionNotFound
		}
		if err != nil {
			return &storage.StorageError{Cause: err}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if pending {
		_, err := s.wait(ctx, id, expected)
		return err
	}
	if current == nil {
		return nil // A late rejection of a token already replaced by another caller.
	}

	done := make(chan error, 1)
	go func() {
		owner := context.WithoutCancel(ctx)
		next, err := rotate(owner, current, refresh)
		done <- s.finish(owner, id, revision, next, err)
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		return err
	}
}

func rotate(ctx context.Context, current *storage.Session, refresh storage.RefreshFunc) (next *storage.Session, err error) {
	ctx, cancel := context.WithTimeout(ctx, refreshTimeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			next, err = nil, storage.ErrRefreshUncertain
		}
	}()
	next, err = refresh(ctx, current)
	if next != nil && err == nil {
		return next, nil
	}
	// A partial replacement accompanied by an error, or a deadline
	// without a complete replacement, cannot prove the token is unspent.
	if next != nil || ctx.Err() != nil {
		return nil, errors.Join(storage.ErrRefreshUncertain, ctx.Err(), err)
	}
	return nil, err
}

// Only the owner can clear the reservation. Logout, a new login (even under
// the same ID), or an abandoned attempt must win over a late response.
func (s *SessionStore) finish(ctx context.Context, id, revision string, next *storage.Session, outcome error) error {
	ctx, cancel := context.WithTimeout(ctx, commitTimeout)
	defer cancel()
	key := sha256.Sum256([]byte(id))
	err := s.withSession(ctx, id, func(tx *sql.Tx, r *sessionRow) error {
		if !r.pending || r.revision != revision {
			return storage.ErrSessionChanged
		}
		if r.blocked {
			return storage.ErrRefreshUncertain
		}
		if errors.Is(outcome, storage.ErrInvalidGrant) || errors.Is(outcome, storage.ErrTokenSubjectMismatch) {
			return affected(tx.ExecContext(ctx, "DELETE FROM airlock_sessions WHERE session_digest = $1 AND "+liveSession, key[:]))
		}
		var backend *storage.StorageError
		if errors.Is(outcome, storage.ErrRefreshUncertain) || errors.As(outcome, &backend) {
			return affected(tx.ExecContext(ctx, `
UPDATE airlock_sessions SET refresh_until = '-infinity', updated_at = clock_timestamp()
WHERE session_digest = $1 AND `+liveSession, key[:]))
		}
		if outcome != nil || next == nil {
			// A definitive failure or no-op did not spend the token. Keep
			// the current ciphertext, including any intervening nonce writes.
			return affected(tx.ExecContext(ctx, `
UPDATE airlock_sessions SET refresh_until = NULL, refresh_failed = $2, updated_at = clock_timestamp()
WHERE session_digest = $1 AND `+liveSession, key[:], outcome != nil))
		}
		version := max(s.active, r.keyVersion)
		sealed, err := sealRotation(s.ciphers[version], id, r.session, next)
		if err != nil {
			return &storage.StorageError{Cause: err}
		}
		return affected(tx.ExecContext(ctx, `
UPDATE airlock_sessions SET ciphertext = $2, key_version = $3,
    refresh_until = NULL, updated_at = clock_timestamp()
WHERE session_digest = $1 AND `+liveSession, key[:], sealed, version))
	})
	if err == nil {
		return outcome
	}
	if err == storage.ErrSessionChanged || err == storage.ErrSessionNotFound || err == storage.ErrRefreshUncertain {
		return err
	}

	// The commit could have succeeded despite a lost response. Only shorten
	// the wait for this exact unresolved reservation. If the database remains
	// unavailable, its original deadline still fails closed.
	_, _ = s.db.ExecContext(ctx, `
UPDATE airlock_sessions SET refresh_until = '-infinity', updated_at = clock_timestamp()
WHERE session_digest = $1 AND revision = $2 AND refresh_until IS NOT NULL AND `+liveSession, key[:], revision)
	return errors.Join(storage.ErrRefreshUncertain, err)
}

func sealRotation(cipher *storage.SessionCipher, id string, current, next *storage.Session) ([]byte, error) {
	snapshot, err := next.Clone()
	if err != nil {
		return nil, err
	}
	pds := current.AuthorizationContext.Identity.PDS
	token := current.AuthorizationContext.AuthorizationServer.TokenEndpoint
	if !current.SameLogin(snapshot) || snapshot.AuthorizationContext.Identity.PDS != pds {
		return nil, errors.New("refresh returned a different login or PDS")
	}
	// The token response owns a shared origin. For a separate origin merge
	// the latest PDS nonce under the row lock, including concurrent writes.
	if !model.SameDPoPNonceOrigin(pds, token) {
		nonce, err := current.DPoPNonces().Get(pds)
		if err != nil {
			return nil, err
		}
		if nonce != "" {
			if err := snapshot.DPoPNonces().Set(pds, nonce); err != nil {
				return nil, err
			}
		}
	}
	return cipher.Seal(id, snapshot)
}
