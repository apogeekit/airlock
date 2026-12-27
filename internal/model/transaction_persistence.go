package model

import (
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// TransactionCipher seals pending logins for server-side storage. It binds each
// record to its initiating browser session and OAuth state.
type TransactionCipher struct {
	aead cipher.AEAD
}

// NewTransactionCipher requires a dedicated, randomly generated AES key (16, 24
// or 32 bytes). Keep it separate from the records and rotate before 2^32 seals.
func NewTransactionCipher(key []byte) (*TransactionCipher, error) {
	aead, err := newRecordCipher(key)
	if err != nil {
		return nil, err
	}
	return &TransactionCipher{aead: aead}, nil
}

// Keep sign-ins readable by older instances during rolling deployments.
// Only signup needs a format without an expected account.
const (
	signInRecordVersion = 1
	signUpRecordVersion = 2
)

type transactionRecord struct {
	Version             int                         `json:"version"`
	Flow                AuthorizationFlow           `json:"flow"`
	Handle              string                      `json:"handle,omitempty"`
	DID                 string                      `json:"did,omitempty"`
	PDS                 string                      `json:"pds,omitempty"`
	AuthorizationServer AuthorizationServerMetadata `json:"authorization_server"`
	ClientID            string                      `json:"client_id"`
	ClientSigningKeyID  string                      `json:"client_signing_key_id"`
	RedirectURI         string                      `json:"redirect_uri"`
	Scope               string                      `json:"scope"`
	PKCE                PKCE                        `json:"pkce"`
	ExpiresAt           time.Time                   `json:"expires_at"`
	DPoPKey             []byte                      `json:"dpop_key"`
	DPoPNonces          map[string]string           `json:"dpop_nonces"`
}

func (r transactionRecord) complete() bool {
	switch r.Flow {
	case "":
		// Original version 1 records had no flow field and allowed an
		// omitted handle. They always bound a DID and PDS.
		if r.Version != signInRecordVersion || r.DID == "" || r.PDS == "" {
			return false
		}
	case FlowSignIn:
		if r.Version != signInRecordVersion || r.DID == "" || r.PDS == "" || r.Handle == "" {
			return false
		}
	case FlowSignUp:
		if r.Version != signUpRecordVersion || r.Handle != "" || r.DID != "" || r.PDS != "" {
			return false
		}
	default:
		return false
	}
	return r.AuthorizationServer.Issuer != "" &&
		r.AuthorizationServer.TokenEndpoint != "" && r.ClientID != "" &&
		r.ClientSigningKeyID != "" && r.RedirectURI != "" && r.Scope != "" &&
		r.PKCE.Verifier != "" && r.PKCE.Challenge == generateCodeChallenge(r.PKCE.Verifier) &&
		!r.ExpiresAt.IsZero()
}

func (c *TransactionCipher) associatedData(browserID, state string) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, errors.New("transaction cipher is not initialized")
	}
	if strings.TrimSpace(browserID) == "" || strings.TrimSpace(state) == "" {
		return nil, errors.New("browser session ID and state are required")
	}
	// The length prefix fixes the boundary even if either ID contains a delimiter.
	binding := binary.AppendUvarint([]byte("airlock:transaction:"), uint64(len(browserID)))
	binding = append(binding, browserID...)
	return append(binding, state...), nil
}

// Seal encrypts the complete transaction. Store the returned bytes as opaque.
func (c *TransactionCipher) Seal(browserID string, transaction *AuthorizationTransaction) ([]byte, error) {
	if transaction == nil {
		return nil, errors.New("seal transaction: transaction is required")
	}
	binding, err := c.associatedData(browserID, transaction.State)
	if err != nil {
		return nil, err
	}
	if transaction.IsExpired(time.Now()) {
		return nil, ErrLoginNotFound
	}
	if transaction.dpopNonces == nil || validateES256Key(transaction.dpopKey) != nil {
		return nil, errors.New("seal transaction: invalid DPoP state")
	}
	key, err := transaction.dpopKey.Bytes()
	if err != nil {
		return nil, errors.New("seal transaction: invalid DPoP key")
	}
	defer clear(key)
	identity := transaction.AuthorizationContext.Identity
	record := transactionRecord{
		Flow:                transaction.Flow,
		Handle:              identity.Handle.String(),
		DID:                 identity.DID,
		PDS:                 identity.PDS,
		AuthorizationServer: transaction.AuthorizationContext.AuthorizationServer,
		ClientID:            transaction.ClientID,
		ClientSigningKeyID:  transaction.ClientSigningKeyID,
		RedirectURI:         transaction.RedirectURI,
		Scope:               transaction.Scope,
		PKCE:                transaction.PKCE,
		ExpiresAt:           transaction.ExpiresAt.UTC(),
		DPoPKey:             key,
		DPoPNonces:          transaction.dpopNonces.clone().byOrigin,
	}
	switch transaction.Flow {
	case FlowSignIn:
		record.Version = signInRecordVersion
	case FlowSignUp:
		record.Version = signUpRecordVersion
	}
	if !record.complete() {
		return nil, errors.New("seal transaction: incomplete transaction")
	}
	plaintext, err := json.Marshal(record)
	if err != nil {
		return nil, errors.New("seal transaction: cannot encode transaction")
	}
	defer clear(plaintext)
	return c.aead.Seal(nil, nil, plaintext, binding), nil
}

// Open authenticates and restores an unexpired record sealed for the same
// browser ID and state. The store is responsible for single-use consumption.
func (c *TransactionCipher) Open(browserID, state string, sealed []byte) (*AuthorizationTransaction, error) {
	binding, err := c.associatedData(browserID, state)
	if err != nil {
		return nil, err
	}
	plaintext, err := c.aead.Open(nil, nil, sealed, binding)
	if err != nil {
		return nil, errors.New("open transaction: authentication failed")
	}
	defer clear(plaintext)
	var record transactionRecord
	if err := json.Unmarshal(plaintext, &record); err != nil {
		return nil, errors.New("open transaction: invalid record")
	}
	defer clear(record.DPoPKey)
	if !record.complete() {
		return nil, errors.New("open transaction: incomplete or unsupported record")
	}
	if record.Flow == "" {
		record.Flow = FlowSignIn
	}
	if !time.Now().Before(record.ExpiresAt) {
		return nil, ErrLoginNotFound
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), record.DPoPKey)
	if err != nil {
		return nil, errors.New("open transaction: invalid DPoP key")
	}
	identity := Identity{DID: record.DID, PDS: record.PDS}
	if record.Handle != "" {
		identity.Handle, err = NewHandle(record.Handle)
		if err != nil {
			return nil, errors.New("open transaction: invalid handle")
		}
	}
	return &AuthorizationTransaction{
		Flow:                 record.Flow,
		AuthorizationContext: AuthorizationContext{Identity: identity, AuthorizationServer: record.AuthorizationServer},
		ClientID:             record.ClientID,
		ClientSigningKeyID:   record.ClientSigningKeyID,
		RedirectURI:          record.RedirectURI,
		Scope:                record.Scope,
		PKCE:                 record.PKCE,
		State:                state,
		ExpiresAt:            record.ExpiresAt,
		dpopKey:              key,
		dpopNonces:           &DPoPNonceStore{byOrigin: record.DPoPNonces},
	}, nil
}
