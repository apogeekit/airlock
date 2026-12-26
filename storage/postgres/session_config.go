package postgres

import (
	"database/sql"
	"errors"
	"time"

	"github.com/apogeekit/airlock/storage"
)

// SessionStoreConfig sets the encryption keys and lifetime of new logins.
type SessionStoreConfig struct {
	// Keys maps positive, increasing versions to dedicated AES keys. Keep
	// older keys available until all their sessions are migrated or removed.
	Keys map[int32][]byte `json:"-"`
	// ActiveKeyVersion selects the key for new sessions. Reading an older
	// session upgrades its encryption. A newer version is never downgraded.
	ActiveKeyVersion int32
	// MaxAge is an absolute lifetime from login, in whole microseconds.
	// Zero leaves the session without a local deadline.
	MaxAge time.Duration
}

func (SessionStoreConfig) String() string     { return "SessionStoreConfig{redacted}" }
func (c SessionStoreConfig) GoString() string { return c.String() }

// NewSessionStore uses the application's PostgreSQL pool and a dedicated
// session key at version 1, with no local expiry. The caller manages the pool
// and schema. Use NewSessionStoreWithConfig for key rotation or a maximum age.
func NewSessionStore(db *sql.DB, key []byte) (*SessionStore, error) {
	return NewSessionStoreWithConfig(db, SessionStoreConfig{
		Keys: map[int32][]byte{1: key}, ActiveKeyVersion: 1,
	})
}

// NewSessionStoreWithConfig validates and snapshots the configuration.
// It does not access the database or retain the caller's key slices.
func NewSessionStoreWithConfig(db *sql.DB, config SessionStoreConfig) (*SessionStore, error) {
	if db == nil {
		return nil, errors.New("postgres session store requires a database")
	}
	if config.MaxAge < 0 || config.MaxAge%time.Microsecond != 0 {
		return nil, errors.New("postgres session maximum age must be a non-negative whole number of microseconds")
	}
	ciphers := make(map[int32]*storage.SessionCipher, len(config.Keys))
	for version, key := range config.Keys {
		if version <= 0 {
			return nil, errors.New("postgres session key versions must be positive")
		}
		cipher, err := storage.NewSessionCipher(key)
		if err != nil {
			return nil, err
		}
		ciphers[version] = cipher
	}
	if ciphers[config.ActiveKeyVersion] == nil {
		return nil, errors.New("postgres session store requires an active encryption key")
	}
	return &SessionStore{db: db, ciphers: ciphers, active: config.ActiveKeyVersion, maxAge: config.MaxAge}, nil
}
