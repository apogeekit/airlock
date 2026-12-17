package model

import "errors"

var ErrLoginNotFound = errors.New("pending login not found or expired")

var ErrSessionExpired = errors.New("session access token expired")

// AuthorizationError reports an OAuth error from a validated callback.
// Code is untrusted; Error does not echo arbitrary callback values.
type AuthorizationError struct{ Code string }

func (e *AuthorizationError) Error() string {
	if e.Code == "access_denied" {
		return "OAuth authorization failed: access_denied"
	}
	return "OAuth authorization failed"
}

// StorageError identifies OAuth persistence failures.
type StorageError struct{ Cause error }

func (e *StorageError) Error() string { return "OAuth storage: " + e.Cause.Error() }
func (e *StorageError) Unwrap() error { return e.Cause }
