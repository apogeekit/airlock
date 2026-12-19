package model

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// SessionCipher seals sessions for server-side storage. The opaque session ID
// is authenticated alongside the record so records cannot be swapped between IDs.
type SessionCipher struct {
	aead cipher.AEAD
}

// NewSessionCipher requires a dedicated, randomly generated AES key (16, 24 or
// 32 bytes). Keep it separate from the records and rotate it before 2^32 seals.
func NewSessionCipher(key []byte) (*SessionCipher, error) {
	aead, err := newRecordCipher(key)
	if err != nil {
		return nil, err
	}
	return &SessionCipher{aead: aead}, nil
}

func newRecordCipher(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

const sessionRecordVersion = 1

// This plaintext format is private to Seal and Open. In particular, neither
// Session nor Handle needs to expose credentials or change its JSON behavior.
type sessionRecord struct {
	Version              int                         `json:"version"`
	Handle               string                      `json:"handle"`
	DID                  string                      `json:"did"`
	PDS                  string                      `json:"pds"`
	AuthorizationServer  AuthorizationServerMetadata `json:"authorization_server"`
	ClientID             string                      `json:"client_id"`
	ClientSigningKeyID   string                      `json:"client_signing_key_id"`
	AccessToken          string                      `json:"access_token"`
	RefreshToken         string                      `json:"refresh_token"`
	AccessTokenExpiresAt time.Time                   `json:"access_token_expires_at"`
	AccessTokenLifetime  time.Duration               `json:"access_token_lifetime_ns,omitempty"`
	Scope                string                      `json:"scope"`
	DPoPKey              []byte                      `json:"dpop_key"`
	DPoPNonces           map[string]string           `json:"dpop_nonces"`
}

func (c *SessionCipher) associatedData(sessionID string) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, errors.New("session cipher is not initialized")
	}
	if strings.TrimSpace(sessionID) == "" {
		return nil, errors.New("session ID is required")
	}
	return []byte("airlock:session:" + sessionID), nil
}

// Seal encrypts a complete session, including the original P-256 private key
// and a snapshot of all per-origin nonces. Store the returned bytes as opaque.
func (c *SessionCipher) Seal(sessionID string, session *Session) ([]byte, error) {
	binding, err := c.associatedData(sessionID)
	if err != nil {
		return nil, err
	}
	snapshot, err := session.Clone()
	if err != nil {
		return nil, err
	}
	key, err := snapshot.dpopKey.Bytes()
	if err != nil {
		return nil, err
	}
	defer clear(key)
	identity := snapshot.AuthorizationContext.Identity
	plaintext, err := json.Marshal(sessionRecord{
		Version:              sessionRecordVersion,
		Handle:               identity.Handle.String(),
		DID:                  identity.DID,
		PDS:                  identity.PDS,
		AuthorizationServer:  snapshot.AuthorizationContext.AuthorizationServer,
		ClientID:             snapshot.ClientID,
		ClientSigningKeyID:   snapshot.ClientSigningKeyID,
		AccessToken:          snapshot.AccessToken,
		RefreshToken:         snapshot.RefreshToken,
		AccessTokenExpiresAt: snapshot.AccessTokenExpiresAt.UTC(),
		AccessTokenLifetime:  snapshot.AccessTokenLifetime,
		Scope:                snapshot.Scope,
		DPoPKey:              key,
		DPoPNonces:           snapshot.dpopNonces.byOrigin,
	})
	if err != nil {
		return nil, errors.New("seal session: cannot encode session")
	}
	defer clear(plaintext)
	return c.aead.Seal(nil, nil, plaintext, binding), nil
}

// Open authenticates and restores a record sealed for the same session ID.
func (c *SessionCipher) Open(sessionID string, sealed []byte) (*Session, error) {
	binding, err := c.associatedData(sessionID)
	if err != nil {
		return nil, err
	}
	plaintext, err := c.aead.Open(nil, nil, sealed, binding)
	if err != nil {
		return nil, errors.New("open session: authentication failed")
	}
	defer clear(plaintext)
	var record sessionRecord
	if json.Unmarshal(plaintext, &record) != nil || record.Version != sessionRecordVersion ||
		!ValidDPoPAccessToken(record.AccessToken) {
		return nil, errors.New("open session: invalid or unsupported record")
	}
	defer clear(record.DPoPKey)
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), record.DPoPKey)
	if err != nil {
		return nil, errors.New("open session: invalid DPoP key")
	}
	identity := Identity{DID: record.DID, PDS: record.PDS}
	if record.Handle != "" {
		identity.Handle, err = NewHandle(record.Handle)
		if err != nil {
			return nil, errors.New("open session: invalid handle")
		}
	}
	return &Session{
		AuthorizationContext: AuthorizationContext{Identity: identity, AuthorizationServer: record.AuthorizationServer},
		ClientID:             record.ClientID,
		ClientSigningKeyID:   record.ClientSigningKeyID,
		AccessToken:          record.AccessToken,
		RefreshToken:         record.RefreshToken,
		AccessTokenExpiresAt: record.AccessTokenExpiresAt,
		AccessTokenLifetime:  record.AccessTokenLifetime,
		Scope:                record.Scope,
		dpopKey:              key,
		dpopNonces:           &DPoPNonceStore{byOrigin: record.DPoPNonces},
	}, nil
}
