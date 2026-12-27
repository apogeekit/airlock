package storage

import "github.com/apogeekit/airlock/internal/model"

// AuthorizationFlow identifies the pending login's identity requirements.
type AuthorizationFlow = model.AuthorizationFlow

const (
	FlowSignIn = model.FlowSignIn
	FlowSignUp = model.FlowSignUp
)

// AuthorizationTransaction is the single-use login record supplied to Save.
// Preserve Flow even when the identity is empty during signup. Use State as
// the unique lookup key and ExpiresAt for cleanup.
type AuthorizationTransaction = model.AuthorizationTransaction

// Session is a credential-bearing snapshot for trusted storage adapters.
// Use Clone for isolation and SameLogin to guard updates across refreshes.
type Session = model.Session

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
