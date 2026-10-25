package atproto

import "errors"

var ErrLoginNotFound = errors.New("pending login not found or expired")

// StorageError identifies OAuth persistence failures.
type StorageError struct{ Cause error }

func (e *StorageError) Error() string { return "OAuth storage: " + e.Cause.Error() }
func (e *StorageError) Unwrap() error { return e.Cause }
