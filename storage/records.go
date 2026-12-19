package storage

import "github.com/apogeekit/airlock/internal/model"

// AuthorizationTransaction is the single-use login record supplied to Save.
// Use State as the unique lookup key and ExpiresAt for cleanup.
type AuthorizationTransaction = model.AuthorizationTransaction

// Session is a credential-bearing snapshot for trusted storage adapters.
// Use Clone for isolation and SameLogin to guard updates across refreshes.
type Session = model.Session

// SessionCipher encrypts and authenticates a session together with its ID.
type SessionCipher = model.SessionCipher

// NewSessionCipher takes a dedicated random 16, 24 or 32 byte AES key.
// Seal(sessionID, session) and Open(sessionID, data) bind a record to that ID.
func NewSessionCipher(key []byte) (*SessionCipher, error) {
	return model.NewSessionCipher(key)
}

// StorageError marks a backend failure. Keep its underlying cause private.
type StorageError = model.StorageError

// Store implementations use these errors to distinguish missing records
// and definitive rejections from potentially spent refresh tokens.
var (
	ErrLoginNotFound        = model.ErrLoginNotFound
	ErrRefreshUncertain     = model.ErrRefreshUncertain
	ErrInvalidGrant         = model.ErrInvalidGrant
	ErrTokenSubjectMismatch = model.ErrTokenSubjectMismatch
)
