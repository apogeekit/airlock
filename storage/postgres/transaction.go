// Package postgres provides optional PostgreSQL stores for pending OAuth
// logins and authenticated sessions.
package postgres

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"

	"github.com/apogeekit/airlock/storage"
)

// TransactionStore shares pending logins between processes using the same
// database and encryption key. Apply schema.sql before using the store.
type TransactionStore struct {
	db     *sql.DB
	cipher *storage.TransactionCipher
}

var _ storage.TransactionStore = (*TransactionStore)(nil)

// NewTransactionStore uses the application's existing PostgreSQL connection
// pool. The caller manages the pool, schema migrations and encryption key.
func NewTransactionStore(db *sql.DB, key []byte) (*TransactionStore, error) {
	if db == nil {
		return nil, errors.New("postgres transaction store requires a database")
	}
	cipher, err := storage.NewTransactionCipher(key)
	if err != nil {
		return nil, err
	}
	return &TransactionStore{db: db, cipher: cipher}, nil
}

const saveTransaction = `
INSERT INTO airlock_pending_logins (state_digest, browser_digest, ciphertext, expires_at_ns)
VALUES ($1, $2, $3, $4)
ON CONFLICT (state_digest) DO UPDATE
SET browser_digest = EXCLUDED.browser_digest,
    ciphertext = EXCLUDED.ciphertext,
    expires_at_ns = EXCLUDED.expires_at_ns
WHERE airlock_pending_logins.expires_at_ns <= EXTRACT(EPOCH FROM clock_timestamp()) * 1000000000
`

// Save persists the login without replacing an unexpired state, even if another
// browser owns that state.
func (s *TransactionStore) Save(ctx context.Context, browserID string, tx *storage.AuthorizationTransaction) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sealed, err := s.cipher.Seal(browserID, tx)
	if err != nil {
		return err
	}
	browser := sha256.Sum256([]byte(browserID))
	state := sha256.Sum256([]byte(tx.State))
	result, err := s.db.ExecContext(ctx, saveTransaction, state[:], browser[:], sealed, tx.ExpiresAt.UnixNano())
	if err != nil {
		return &storage.StorageError{Cause: err}
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return &storage.StorageError{Cause: err}
	}
	if affected == 0 {
		return storage.ErrDuplicateState
	}
	return nil
}

const takeTransaction = `
DELETE FROM airlock_pending_logins
WHERE state_digest = $1 AND browser_digest = $2
RETURNING ciphertext
`

// Take atomically consumes the state only when it belongs to the supplied
// browser. An expired record cannot be opened even if it has yet to be pruned.
func (s *TransactionStore) Take(ctx context.Context, browserID, state string) (*storage.AuthorizationTransaction, error) {
	if browserID == "" || state == "" {
		return nil, storage.ErrLoginNotFound
	}
	browser := sha256.Sum256([]byte(browserID))
	stateDigest := sha256.Sum256([]byte(state))
	var sealed []byte
	err := s.db.QueryRowContext(ctx, takeTransaction, stateDigest[:], browser[:]).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, storage.ErrLoginNotFound
	}
	if err != nil {
		return nil, &storage.StorageError{Cause: err}
	}
	tx, err := s.cipher.Open(browserID, state, sealed)
	if errors.Is(err, storage.ErrLoginNotFound) {
		return nil, storage.ErrLoginNotFound
	}
	if err != nil {
		return nil, &storage.StorageError{Cause: err}
	}
	return tx, nil
}
