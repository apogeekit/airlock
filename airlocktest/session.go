// Package airlocktest provides synthetic records for testing Airlock storage adapters.
package airlocktest

import (
	"testing"

	"github.com/apogeekit/airlock/internal/testsession"
	"github.com/apogeekit/airlock/storage"
)

// NewSession returns a refreshable test session with dummy tokens and a fresh
// DPoP key and nonce store. It performs no network requests. The session does
// not represent an authenticated user and must only be used in tests.
func NewSession(t testing.TB) *storage.Session {
	t.Helper()
	return testsession.New(t)
}
