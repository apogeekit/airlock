package storage

import "github.com/apogeekit/airlock/internal/model"

// SessionCipher encrypts and authenticates a session together with its ID.
type SessionCipher model.SessionCipher

// NewSessionCipher takes a dedicated random 16, 24 or 32 byte AES key.
// Keep it outside the database and rotate before 2^32 seals per key.
func NewSessionCipher(key []byte) (*SessionCipher, error) {
	c, err := model.NewSessionCipher(key)
	return (*SessionCipher)(c), err
}

// Seal snapshots the session including credentials, the private DPoP key and
// per-origin nonces. Store the result as opaque bytes.
func (c *SessionCipher) Seal(sessionID string, session *Session) ([]byte, error) {
	return (*model.SessionCipher)(c).Seal(sessionID, session)
}

// Open authenticates and restores the record for the original session ID.
func (c *SessionCipher) Open(sessionID string, data []byte) (*Session, error) {
	return (*model.SessionCipher)(c).Open(sessionID, data)
}

// TransactionCipher encrypts pending logins and binds each record to its
// initiating browser and OAuth state. The store must enforce single use.
type TransactionCipher model.TransactionCipher

// NewTransactionCipher takes a dedicated random 16, 24 or 32 byte AES key.
// Keep it outside the database and rotate before 2^32 seals per key.
func NewTransactionCipher(key []byte) (*TransactionCipher, error) {
	c, err := model.NewTransactionCipher(key)
	return (*TransactionCipher)(c), err
}

// Seal snapshots the pending login after PAR, including PKCE, signing key ID,
// the private DPoP key and per-origin nonces.
func (c *TransactionCipher) Seal(browserID string, tx *AuthorizationTransaction) ([]byte, error) {
	return (*model.TransactionCipher)(c).Seal(browserID, tx)
}

// Open restores the record only for the original browser ID and callback
// state. An expired record returns ErrLoginNotFound.
func (c *TransactionCipher) Open(browserID, state string, data []byte) (*AuthorizationTransaction, error) {
	return (*model.TransactionCipher)(c).Open(browserID, state, data)
}
