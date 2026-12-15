// Package storage defines persistence contracts for Airlock.
package storage

import (
	"context"
	"errors"
	"maps"
	"sync"
	"time"

	"github.com/apogeekit/airlock/model"
)

// ErrDuplicateState means a pending transaction already owns the state.
var ErrDuplicateState = errors.New("duplicate pending login state")

// TransactionStore binds pending logins to browser sessions. Implementations
// must be safe for concurrent use and preserve the entire transaction, including
// the DPoP key and nonces that ordinary JSON encoding omits. Report backend
// failures as *model.StorageError.
type TransactionStore interface {
	// Call Save after the pushed authorization request so the transaction
	// includes the selected signing key ID and latest DPoP nonce.
	// Save requires a non-empty session ID and state and an unexpired transaction.
	// A session may have multiple pending states. A state already pending in
	// any session must return ErrDuplicateState without replacing the original.
	Save(ctx context.Context, sessionID string, transaction *model.AuthorizationTransaction) error

	// Take atomically retrieves and removes the transaction for sessionID and
	// state. Missing, expired and wrong-session lookups return model.ErrLoginNotFound.
	// A session mismatch must leave the transaction available to its owner.
	Take(ctx context.Context, sessionID, state string) (*model.AuthorizationTransaction, error)
}

// MemoryTransactionStore holds pending logins in one process. Its zero value
// is ready for use. Do not copy a store after first use.
type MemoryTransactionStore struct {
	mu        sync.Mutex
	byState   map[string]*pendingTransaction
	nextSweep time.Time
}

type pendingTransaction struct {
	sessionID   string
	transaction model.AuthorizationTransaction
}

// NewMemoryTransactionStore returns an empty, process-local transaction store.
func NewMemoryTransactionStore() *MemoryTransactionStore {
	return &MemoryTransactionStore{}
}

// Save copies the transaction by value, retaining its DPoP key and nonce store.
func (s *MemoryTransactionStore) Save(ctx context.Context, sessionID string, transaction *model.AuthorizationTransaction) error {
	if sessionID == "" || transaction == nil || transaction.State == "" {
		return errors.New("save transaction: session ID, transaction and state are required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	if transaction.IsExpired(now) {
		return errors.New("save transaction: transaction expired")
	}
	if existing := s.byState[transaction.State]; existing != nil && !existing.transaction.IsExpired(now) {
		return ErrDuplicateState
	}

	// Reclaim abandoned logins without scanning the map on every request.
	if !now.Before(s.nextSweep) {
		maps.DeleteFunc(s.byState, func(_ string, pending *pendingTransaction) bool {
			return pending.transaction.IsExpired(now)
		})
		s.nextSweep = now.Add(time.Minute)
	}
	if s.byState == nil {
		s.byState = make(map[string]*pendingTransaction)
	}
	s.byState[transaction.State] = &pendingTransaction{sessionID: sessionID, transaction: *transaction}
	return nil
}

// Take consumes a pending login only for the initiating browser session.
func (s *MemoryTransactionStore) Take(ctx context.Context, sessionID, state string) (*model.AuthorizationTransaction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pending := s.byState[state]
	if pending == nil || pending.sessionID != sessionID {
		return nil, model.ErrLoginNotFound
	}
	delete(s.byState, state)
	if pending.transaction.IsExpired(time.Now()) {
		return nil, model.ErrLoginNotFound
	}
	return &pending.transaction, nil
}
