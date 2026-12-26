package postgres_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/apogeekit/airlock"
	"github.com/apogeekit/airlock/internal/model"
	"github.com/apogeekit/airlock/storage"
	"github.com/apogeekit/airlock/storage/postgres"
)

const (
	baseURL = "https://app.example.com"
	pds     = "https://pds.example"
	token   = "https://auth.example/token"
)

type sessions struct {
	id         string
	key        []byte
	db         *sql.DB
	a, b       *postgres.SessionStore
	signingKey *ecdsa.PrivateKey
}

func newSessions(t *testing.T) *sessions {
	t.Helper()
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := &sessions{id: rand.Text(), key: make([]byte, 32), db: openDB(t), signingKey: signingKey}
	rand.Read(s.key)
	s.a, err = postgres.NewSessionStore(s.db, s.key)
	if err != nil {
		t.Fatal(err)
	}
	s.b, err = postgres.NewSessionStore(openDB(t), s.key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.a.Delete(context.Background(), s.id) })
	return s
}

// Give each synthetic login its own DPoP key under the same client and DID.
func (s *sessions) login(t *testing.T) *storage.Session {
	t.Helper()
	public, err := s.signingKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	client, err := model.NewClientMetadata(public, model.ClientConfig{BaseURL: baseURL, Scope: "atproto"})
	if err != nil {
		t.Fatal(err)
	}
	auth := &model.AuthorizationContext{
		Identity:            model.Identity{DID: "did:web:alice.example.com", PDS: pds},
		AuthorizationServer: model.AuthorizationServerMetadata{Issuer: "https://auth.example", TokenEndpoint: token},
	}
	tx, err := model.NewAuthorizationTransaction(auth, client, client.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.DPoPNonces().Set(token, "issuer-nonce"); err != nil {
		t.Fatal(err)
	}
	current, err := model.NewSession(tx, &model.TokenResponse{
		AccessToken: "synthetic-access", RefreshToken: "synthetic-refresh", TokenType: "DPoP",
		ExpiresIn: new(int64(3600)), Scope: "atproto", Subject: auth.Identity.DID,
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return current
}

func (s *sessions) save(t *testing.T) *storage.Session {
	t.Helper()
	current := s.login(t)
	if err := s.a.Save(t.Context(), s.id, current); err != nil {
		t.Fatal(err)
	}
	return current
}

func neverRefresh(t *testing.T) storage.RefreshFunc {
	return func(context.Context, *storage.Session) (*storage.Session, error) {
		t.Error("unexpected refresh callback")
		return nil, storage.ErrRefreshUncertain
	}
}

func TestSessionAcrossClients(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	original := s.save(t)
	cfg := airlock.Config{BaseURL: baseURL, SigningKey: s.signingKey, Stores: airlock.MemoryStores()}
	cfg.Stores.Sessions = s.b
	client, err := airlock.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Stores.Sessions = s.a
	other, err := airlock.NewSignIn(cfg)
	if err != nil {
		t.Fatal(err)
	}
	account, err := client.GetSession(ctx, s.id)
	if err != nil || account.DID != original.AuthorizationContext.Identity.DID || account.PDS != pds {
		t.Fatalf("account lookup: %v", err)
	}
	if _, err := s.b.Get(ctx, account.DID); !errors.Is(err, storage.ErrSessionNotFound) {
		t.Fatalf("lookup by DID: %v", err)
	}
	second := s.login(t)
	second.AccessTokenExpiresAt, second.RefreshToken = time.Now().Add(-time.Hour), ""
	otherID := rand.Text()
	if err := s.b.Save(ctx, otherID, second); err != nil {
		t.Fatal(err)
	}
	defer s.b.Delete(ctx, otherID)
	if _, err := client.GetSession(ctx, otherID); !errors.Is(err, airlock.ErrSessionExpired) {
		t.Fatalf("expired non-refreshable account: %v", err)
	}
	if err := other.DeleteSession(ctx, s.id); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetSession(ctx, s.id); !errors.Is(err, airlock.ErrReauthenticationRequired) {
		t.Fatalf("account survived logout: %v", err)
	}
	if err := s.b.Delete(ctx, s.id); !errors.Is(err, storage.ErrSessionNotFound) {
		t.Fatalf("second logout: %v", err)
	}
	if got, err := s.a.Get(ctx, otherID); err != nil || !second.SameLogin(got) {
		t.Fatalf("lost another login for the same DID: %v", err)
	}
}

func TestSessionRecord(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	original := s.save(t)
	digest := sha256.Sum256([]byte(s.id))
	var data []byte
	if err := s.db.QueryRowContext(ctx, "SELECT ciphertext FROM airlock_sessions WHERE session_digest = $1", digest[:]).Scan(&data); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{s.id, original.AccessToken, original.RefreshToken, "issuer-nonce", original.AuthorizationContext.Identity.DID} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatal("plaintext in stored session")
		}
	}
	cipher, err := storage.NewSessionCipher(s.key)
	if err != nil {
		t.Fatal(err)
	}
	want, err := cipher.Open(s.id, data)
	if err != nil || !original.SameLogin(want) {
		t.Fatalf("session cipher round trip: %v", err)
	}
	original.AccessToken = "modified"
	for range 2 {
		got, err := s.b.Get(ctx, s.id)
		if err != nil || !want.SameLogin(got) || !got.AccessTokenExpiresAt.Equal(want.AccessTokenExpiresAt) ||
			got.AccessToken != want.AccessToken || got.RefreshToken != want.RefreshToken {
			t.Fatalf("snapshot not isolated: %v", err)
		}
		if nonce, err := got.DPoPNonces().Get(token); err != nil || nonce != "issuer-nonce" {
			t.Fatal("lost nonce")
		}
		got.RefreshToken = "modified"
		if err := got.DPoPNonces().Set(token, "modified"); err != nil {
			t.Fatal(err)
		}
	}

	wrong, err := postgres.NewSessionStore(s.db, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	var backend *storage.StorageError
	if got, err := wrong.Get(ctx, s.id); got != nil || !errors.As(err, &backend) {
		t.Fatalf("wrong key: %v", err)
	}
	otherID := rand.Text()
	other := sha256.Sum256([]byte(otherID))
	if _, err := s.db.ExecContext(ctx, "INSERT INTO airlock_sessions (session_digest, ciphertext) VALUES ($1,$2)", other[:], data); err != nil {
		t.Fatal(err)
	}
	defer s.a.Delete(ctx, otherID)
	if got, err := s.a.Get(ctx, otherID); got != nil || !errors.As(err, &backend) {
		t.Fatalf("swapped record: %v", err)
	}
	if err := s.b.Refresh(ctx, otherID, want, neverRefresh(t)); !errors.As(err, &backend) {
		t.Fatalf("refresh on corrupt record: %v", err)
	}
}

func TestSessionWriteGuards(t *testing.T) {
	ctx := t.Context()
	s := newSessions(t)
	original := s.save(t)
	for _, change := range []func(*storage.Session){
		func(v *storage.Session) { v.AccessToken = "other" },
		func(v *storage.Session) { v.RefreshToken = "other" },
		func(v *storage.Session) { v.AccessTokenExpiresAt = time.Time{} },
		func(v *storage.Session) { v.AccessTokenLifetime = 0 },
		func(v *storage.Session) { v.Scope = "atproto transition:generic" },
	} {
		modified := *original
		change(&modified)
		if err := s.b.Save(ctx, s.id, &modified); !errors.Is(err, storage.ErrSessionChanged) {
			t.Fatalf("Save changed credentials: %v", err)
		}
	}
	if err := s.a.UpdatePDSNonce(ctx, s.id, original, "latest"); err != nil {
		t.Fatal(err)
	}
	// A repeated Save might still carry the snapshot from before the
	// nonce write. It cannot safely update an existing login's nonces.
	if err := s.b.Save(ctx, s.id, original); err != nil {
		t.Fatal(err)
	}
	wrong := *original
	wrong.AuthorizationContext.Identity.PDS = "https://different.example"
	for _, expected := range []*storage.Session{nil, &wrong, s.login(t)} {
		if err := s.b.UpdatePDSNonce(ctx, s.id, expected, "wrong"); !errors.Is(err, storage.ErrSessionChanged) {
			t.Fatalf("nonce for wrong login or PDS: %v", err)
		}
	}
	if err := s.b.UpdatePDSNonce(ctx, s.id, original, "invalid nonce"); err == nil {
		t.Fatal("invalid nonce accepted")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, getErr := s.a.Get(canceled, s.id)
	for _, err := range []error{getErr, s.b.Save(canceled, s.id, s.login(t)), s.b.Delete(canceled, s.id),
		s.b.Refresh(canceled, s.id, original, neverRefresh(t)), s.b.UpdatePDSNonce(canceled, s.id, original, "canceled")} {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("canceled operation: %v", err)
		}
	}
	current, err := s.a.Get(ctx, s.id)
	if err != nil || !original.SameLogin(current) {
		t.Fatalf("lost original login: %v", err)
	}
	if nonce, _ := current.DPoPNonces().Get(pds); nonce != "latest" {
		t.Fatal("unexpected nonce change")
	}
}
