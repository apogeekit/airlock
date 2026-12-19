package storage

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/apogeekit/airlock/model"
)

// ErrSessionNotFound means no authenticated session exists for the supplied ID.
var ErrSessionNotFound = errors.New("session not found")

// ErrSessionChanged signals a replaced login, stale revision, or spent refresh token.
var ErrSessionChanged = errors.New("session changed")

// SessionStore keys sessions by opaque ID, not DID. Implementations must
// support concurrent use, preserve DPoP keys and per-origin nonces, and
// report backend failures as *model.StorageError.
type SessionStore interface {
	// Save creates or replaces a login. For an existing login, only Refresh
	// may replace credentials in a RefreshableSessionStore.
	Save(ctx context.Context, sessionID string, session *model.Session) error

	// Get returns a copy or ErrSessionNotFound. Token expiry does not end the session.
	Get(ctx context.Context, sessionID string) (*model.Session, error)

	// Delete removes only this session, or returns ErrSessionNotFound.
	Delete(ctx context.Context, sessionID string) error
}

// PDSNonceStore persists nonces from authenticated XRPC requests.
type PDSNonceStore interface {
	SessionStore

	// UpdatePDSNonce atomically changes only the verified PDS origin's nonce
	// on the current login, including during rotation. Return ErrSessionNotFound
	// on logout or ErrSessionChanged if the login or PDS changed.
	UpdatePDSNonce(ctx context.Context, sessionID string, expected *model.Session, nonce string) error
}

// RefreshFunc returns a replacement for the supplied snapshot, or (nil, nil) to keep it.
type RefreshFunc func(context.Context, *model.Session) (*model.Session, error)

// RefreshableSessionStore coordinates token rotation across clients.
type RefreshableSessionStore interface {
	SessionStore

	// Refresh serializes by ID. Reload under the lock and verify SameLogin
	// against expected before starting or joining a refresh for that revision.
	// Skip rotation if another caller has already replaced the access token.
	// Cancellation stops the wait, not the rotation. Never replay a spent token.
	// Commit atomically before success. Return ErrSessionNotFound on deletion
	// or ErrSessionChanged on replacement, even if the ID was reused.
	// Invalidate the attempted revision on ErrInvalidGrant or ErrTokenSubjectMismatch.
	// Block reuse on ErrRefreshUncertain or a failed commit after rotation.
	Refresh(ctx context.Context, sessionID string, expected *model.Session, refresh RefreshFunc) error
}

// MemorySessionStore holds sessions in one process until deleted or replaced.
// Its zero value is ready for use. Do not copy a store after first use.
type MemorySessionStore struct {
	mu         sync.RWMutex
	sessions   map[[sha256.Size]byte]storedSession
	refreshing map[[sha256.Size]byte]*sessionRefresh
}

type storedSession struct {
	snapshot   *model.Session
	refreshErr error
}

func sameCredentials(a, b *model.Session) bool {
	return a.AccessToken == b.AccessToken && a.RefreshToken == b.RefreshToken &&
		a.AccessTokenExpiresAt.Equal(b.AccessTokenExpiresAt) &&
		a.AccessTokenLifetime == b.AccessTokenLifetime && a.Scope == b.Scope
}

type sessionRefresh struct {
	original *model.Session
	pdsNonce string // Latest PDS nonce received during rotation.
	done     chan struct{}
	err      error
}

// NewMemorySessionStore returns an empty, process-local session store.
func NewMemorySessionStore() *MemorySessionStore {
	return &MemorySessionStore{}
}

// Store only the digest of the browser's bearer credential.
func sessionKey(sessionID string) [sha256.Size]byte {
	return sha256.Sum256([]byte(sessionID))
}

// Save creates or replaces a login. Use UpdatePDSNonce for in-flight requests.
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
		s.sessions = make(map[[sha256.Size]byte]storedSession)
	}
	entry := s.sessions[key]
	if snapshot.SameLogin(entry.snapshot) && (entry.refreshErr != nil || !sameCredentials(snapshot, entry.snapshot)) {
		return ErrSessionChanged
	}
	s.sessions[key] = storedSession{snapshot: snapshot}
	return nil
}

// Get returns an independent snapshot without refreshing it.
func (s *MemorySessionStore) Get(ctx context.Context, sessionID string) (*model.Session, error) {
	key := sessionKey(sessionID)
	s.mu.RLock()
	entry := s.sessions[key]
	s.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if entry.snapshot == nil {
		return nil, ErrSessionNotFound
	}
	if entry.refreshErr == model.ErrRefreshUncertain {
		return nil, model.ErrRefreshUncertain
	}
	return entry.snapshot.Clone()
}

// UpdatePDSNonce keeps the revision stable so an in-flight refresh can commit.
func (s *MemorySessionStore) UpdatePDSNonce(ctx context.Context, sessionID string, expected *model.Session, nonce string) error {
	key := sessionKey(sessionID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	entry := s.sessions[key]
	current := entry.snapshot
	if current == nil {
		return ErrSessionNotFound
	}
	pds := current.AuthorizationContext.Identity.PDS
	if !expected.SameLogin(current) || expected.AuthorizationContext.Identity.PDS != pds {
		return ErrSessionChanged
	}
	if entry.refreshErr != nil {
		return entry.refreshErr
	}
	if err := current.DPoPNonces().Set(pds, nonce); err != nil {
		return err
	}
	if pending := s.refreshing[key]; pending != nil && pending.original == current {
		pending.pdsNonce = nonce
	}
	return nil
}

// Delete removes the session identified by sessionID.
func (s *MemorySessionStore) Delete(ctx context.Context, sessionID string) error {
	key := sessionKey(sessionID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.sessions[key].snapshot == nil {
		return ErrSessionNotFound
	}
	delete(s.sessions, key)
	return nil
}

// Refresh coordinates one in-flight rotation per ID without blocking Save or Delete.
func (s *MemorySessionStore) Refresh(ctx context.Context, sessionID string, expected *model.Session, refresh RefreshFunc) error {
	if refresh == nil {
		return errors.New("refresh session: callback is required")
	}
	key := sessionKey(sessionID)
	for {
		s.mu.Lock()
		if err := ctx.Err(); err != nil {
			s.mu.Unlock()
			return err
		}
		entry := s.sessions[key]
		current := entry.snapshot
		if current == nil {
			s.mu.Unlock()
			return ErrSessionNotFound
		}
		if entry.refreshErr != nil {
			s.mu.Unlock()
			return entry.refreshErr
		}
		if !expected.SameLogin(current) {
			s.mu.Unlock()
			return ErrSessionChanged
		}
		pending := s.refreshing[key]
		if pending == nil {
			// A late 401 must not reserve the new token's refresh slot.
			if current.AccessToken != expected.AccessToken {
				s.mu.Unlock()
				return nil
			}
			if s.refreshing == nil {
				s.refreshing = make(map[[sha256.Size]byte]*sessionRefresh)
			}
			pending = &sessionRefresh{original: current, done: make(chan struct{})}
			s.refreshing[key] = pending
			go s.runRefresh(ctx, key, pending, refresh)
		}
		s.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-pending.done:
			if pending.original == current {
				return pending.err
			}
			// A different revision finished. Recheck ours.
		}
	}
}

func (s *MemorySessionStore) runRefresh(ctx context.Context, key [sha256.Size]byte, pending *sessionRefresh, refresh RefreshFunc) {
	// A disconnect must not discard a rotation the server already processed.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	var snapshot *model.Session
	err := model.ErrRefreshUncertain
	defer func() {
		if recover() != nil {
			err = model.ErrRefreshUncertain
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		pending.err = s.finishRefresh(key, pending, snapshot, err)
		delete(s.refreshing, key)
		close(pending.done)
	}()

	snapshot, err = pending.replace(ctx, refresh)
}

// Apply the outcome and the revision check under the same lock.
func (s *MemorySessionStore) finishRefresh(key [sha256.Size]byte, pending *sessionRefresh, next *model.Session, err error) error {
	original := pending.original
	entry := s.sessions[key]
	if entry.snapshot == nil {
		return ErrSessionNotFound
	}
	rejected := errors.Is(err, model.ErrInvalidGrant) || errors.Is(err, model.ErrTokenSubjectMismatch)
	if rejected && entry.snapshot == original {
		delete(s.sessions, key)
		return err
	}

	var storageErr *model.StorageError
	uncertain := errors.Is(err, model.ErrRefreshUncertain) || errors.As(err, &storageErr)
	if entry.snapshot != original {
		// A concurrent Save can retain the token the server just consumed.
		if !original.SameLogin(entry.snapshot) || entry.snapshot.RefreshToken != original.RefreshToken {
			return ErrSessionChanged
		}
		if rejected || (next != nil && next.RefreshToken != original.RefreshToken) {
			entry.refreshErr = ErrSessionChanged
		}
		err = errors.Join(ErrSessionChanged, err)
	} else if err == nil && next != nil {
		pds := original.AuthorizationContext.Identity.PDS
		token := original.AuthorizationContext.AuthorizationServer.TokenEndpoint
		// On a shared origin the token response already supplied the nonce.
		if pending.pdsNonce != "" && !model.SameDPoPNonceOrigin(pds, token) {
			if err := next.DPoPNonces().Set(pds, pending.pdsNonce); err != nil {
				entry.refreshErr = model.ErrRefreshUncertain
				s.sessions[key] = entry
				return &model.StorageError{Cause: err}
			}
		}
		entry.snapshot = next
	}
	if uncertain {
		entry.refreshErr = model.ErrRefreshUncertain
	}
	s.sessions[key] = entry
	return err
}

func (r *sessionRefresh) replace(ctx context.Context, refresh RefreshFunc) (*model.Session, error) {
	current, err := r.original.Clone()
	if err != nil {
		return nil, err
	}
	next, err := refresh(ctx, current)
	if err != nil || next == nil {
		return nil, err
	}
	snapshot, err := next.Clone()
	if err != nil {
		return nil, &model.StorageError{Cause: err}
	}
	return snapshot, nil
}

func (*MemorySessionStore) String() string     { return "MemorySessionStore{redacted}" }
func (s *MemorySessionStore) GoString() string { return s.String() }
