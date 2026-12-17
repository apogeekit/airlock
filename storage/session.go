package storage

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"

	"github.com/apogeekit/airlock/model"
)

// ErrSessionNotFound means no authenticated session exists for the supplied ID.
var ErrSessionNotFound = errors.New("session not found")

// SessionStore holds authenticated sessions by opaque, application-issued ID.
// A DID can have several independent sessions. Implementations must be safe for
// concurrent use, preserve the DPoP key and per-origin nonces, and report
// backend failures as *model.StorageError. Ordinary session JSON is incomplete;
// durable stores can use model.SessionCipher.
type SessionStore interface {
	// Save creates or replaces a complete session for a non-blank ID.
	// Subsequent changes to session must not affect the saved snapshot.
	Save(ctx context.Context, sessionID string, session *model.Session) error

	// Get returns an independent copy without consuming the session, or
	// ErrSessionNotFound. Access token expiry does not end the session.
	Get(ctx context.Context, sessionID string) (*model.Session, error)

	// Delete removes only this session, or returns ErrSessionNotFound.
	Delete(ctx context.Context, sessionID string) error
}

// MemorySessionStore holds sessions in one process until deleted or replaced.
// Its zero value is ready for use. Do not copy a store after first use.
type MemorySessionStore struct {
	mu       sync.RWMutex
	sessions map[[sha256.Size]byte]*model.Session
}

// NewMemorySessionStore returns an empty, process-local session store.
func NewMemorySessionStore() *MemorySessionStore {
	return &MemorySessionStore{}
}

// Index by digest so the store never retains the browser's bearer credential,
// even when a containing struct is logged without invoking String.
func sessionKey(sessionID string) [sha256.Size]byte {
	return sha256.Sum256([]byte(sessionID))
}

// Save stores an independent snapshot, including the session's DPoP state.
func (s *MemorySessionStore) Save(ctx context.Context, sessionID string, session *model.Session) error {
	if strings.TrimSpace(sessionID) == "" {
		return errors.New("save session: session ID is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	snapshot, err := session.Clone()
	if err != nil {
		return err
	}
	key := sessionKey(sessionID)

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.sessions == nil {
		s.sessions = make(map[[sha256.Size]byte]*model.Session)
	}
	s.sessions[key] = snapshot
	return nil
}

// Get returns a copy that the caller can modify and save again.
func (s *MemorySessionStore) Get(ctx context.Context, sessionID string) (*model.Session, error) {
	// Saved snapshots are immutable, so copying need not block writers.
	key := sessionKey(sessionID)
	s.mu.RLock()
	session := s.sessions[key]
	s.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if session == nil {
		return nil, ErrSessionNotFound
	}
	return session.Clone()
}

// Delete removes the session identified by sessionID.
func (s *MemorySessionStore) Delete(ctx context.Context, sessionID string) error {
	key := sessionKey(sessionID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.sessions[key] == nil {
		return ErrSessionNotFound
	}
	delete(s.sessions, key)
	return nil
}

// Avoid formatting the live map during concurrent use.
func (*MemorySessionStore) String() string     { return "MemorySessionStore{redacted}" }
func (s *MemorySessionStore) GoString() string { return s.String() }
