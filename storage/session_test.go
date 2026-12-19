package storage

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apogeekit/airlock/internal/model"
)

func authenticatedSession(t *testing.T) *model.Session {
	t.Helper()
	handle, err := model.NewHandle("alice.example.com")
	if err != nil {
		t.Fatal(err)
	}
	auth := &model.AuthorizationContext{
		Identity: model.Identity{Handle: handle, DID: "did:web:alice.example.com", PDS: "https://pds.example"},
		AuthorizationServer: model.AuthorizationServerMetadata{
			Issuer:                        "https://auth.example",
			TokenEndpoint:                 "https://auth.example/token",
			ScopesSupported:               []string{"atproto"},
			RequireRequestURIRegistration: new(true),
		},
	}
	client := &model.ClientMetadata{
		ClientID:     "https://app.example/oauth/client-metadata.json",
		RedirectURIs: []string{"https://app.example/oauth/callback"},
		Scope:        "atproto",
		JWKS:         model.JWKS{Keys: []model.JWK{{Kid: "client-key"}}},
	}
	tx, err := model.NewAuthorizationTransaction(auth, client, client.Scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.DPoPNonces().Set(auth.AuthorizationServer.TokenEndpoint, "token-nonce"); err != nil {
		t.Fatal(err)
	}
	session, err := model.NewSession(tx, &model.TokenResponse{
		AccessToken: "private-access", RefreshToken: "private-refresh", TokenType: "DPoP",
		ExpiresIn: new(int64(3600)), Scope: "atproto", Subject: auth.Identity.DID,
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return session
}

func TestMemorySessionStoreLifecycle(t *testing.T) {
	var store SessionStore = NewMemorySessionStore()
	ctx := t.Context()
	phone, laptop := authenticatedSession(t), authenticatedSession(t)
	phone.AccessTokenExpiresAt = time.Now().Add(-time.Hour)
	laptop.RefreshToken, laptop.AccessTokenExpiresAt = "", time.Time{}
	for id, session := range map[string]*model.Session{"phone": phone, "laptop": laptop} {
		if err := store.Save(ctx, id, session); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := store.Get(ctx, phone.AuthorizationContext.Identity.DID); got != nil || !errors.Is(err, ErrSessionNotFound) {
		t.Error("session was retrievable by DID")
	}

	got, err := store.Get(ctx, "phone")
	if err != nil || got.AccessTokenExpiresAt != phone.AccessTokenExpiresAt || !got.DPoPKey().Equal(phone.DPoPKey()) {
		t.Fatalf("lost the phone session when its access token expired: %v", err)
	}
	if err := got.DPoPNonces().Set("https://auth.example/token", "next"); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, "phone", got); err != nil {
		t.Fatal(err)
	}
	updated, err := store.Get(ctx, "phone")
	if err != nil || updated.AccessToken != got.AccessToken || updated.RefreshToken != got.RefreshToken ||
		updated.AccessTokenExpiresAt != got.AccessTokenExpiresAt || !updated.DPoPKey().Equal(phone.DPoPKey()) {
		t.Fatalf("session update did not preserve credentials: %v", err)
	}
	if nonce, err := updated.DPoPNonces().Get("https://auth.example"); err != nil || nonce != "next" {
		t.Error("session update lost the new nonce")
	}

	if err := store.Delete(ctx, "phone"); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Get(ctx, "phone"); got != nil || !errors.Is(err, ErrSessionNotFound) {
		t.Error("expected ErrSessionNotFound after deletion")
	}
	if err := store.Delete(ctx, "phone"); !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("second Delete: %v, want ErrSessionNotFound", err)
	}
	other, err := store.Get(ctx, "laptop")
	if err != nil || other.AccessToken != laptop.AccessToken || !other.DPoPKey().Equal(laptop.DPoPKey()) ||
		other.RefreshToken != "" || !other.AccessTokenExpiresAt.IsZero() {
		t.Fatalf("changing the phone session affected another session for the same DID: %v", err)
	}
}

func TestMemorySessionStoreIsolation(t *testing.T) {
	var app struct{ sessions MemorySessionStore }
	store := &app.sessions
	ctx := t.Context()
	session := authenticatedSession(t)
	key, err := session.DPoPKey().Bytes()
	if err != nil {
		t.Fatal(err)
	}
	const id = "private-id"
	if err := store.Save(ctx, id, session); err != nil {
		t.Fatal(err)
	}
	// Mutate first the input to Save and then the result of Get.
	for _, source := range []string{"Save input", "Get result"} {
		session.AccessToken = "changed"
		session.AuthorizationContext.AuthorizationServer.ScopesSupported[0] = "changed"
		*session.AuthorizationContext.AuthorizationServer.RequireRequestURIRegistration = false
		*session.DPoPKey() = ecdsa.PrivateKey{}
		if err := session.DPoPNonces().Set("https://auth.example", "changed"); err != nil {
			t.Fatal(err)
		}

		session, err = store.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		server := session.AuthorizationContext.AuthorizationServer
		if session.AccessToken != "private-access" || session.ClientSigningKeyID != "client-key" ||
			session.AuthorizationContext.Identity.Handle.String() != "alice.example.com" ||
			server.ScopesSupported[0] != "atproto" || !*server.RequireRequestURIRegistration {
			t.Errorf("modifying %s changed the stored session", source)
		}
		if got, err := session.DPoPKey().Bytes(); err != nil || !bytes.Equal(got, key) {
			t.Errorf("modifying %s changed the stored DPoP key", source)
		}
		if nonce, err := session.DPoPNonces().Get(server.TokenEndpoint); err != nil || nonce != "token-nonce" {
			t.Errorf("modifying %s changed the stored nonce", source)
		}
	}
	if log := fmt.Sprintf("%v %+v %#v %+v %#v", store, store, store, &app, &app); strings.Contains(log, "private-") {
		t.Error("store formatting exposed session data")
	}
}

func TestMemorySessionStoreInvalidInput(t *testing.T) {
	var store MemorySessionStore
	ctx := t.Context()
	session := authenticatedSession(t)
	for _, id := range []string{"", "  "} {
		if err := store.Save(ctx, id, session); err == nil {
			t.Error("Save accepted a blank ID")
		}
	}
	if err := store.Save(ctx, "id", nil); err == nil {
		t.Error("Save accepted a nil session")
	}
	if err := store.Save(ctx, "id", session); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(session)
	if err != nil {
		t.Fatal(err)
	}
	var redacted model.Session
	if err := json.Unmarshal(data, &redacted); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, "id", &redacted); err == nil {
		t.Error("Save accepted a session restored from redacted JSON")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	session.AccessToken = "changed"
	if err := store.Save(canceled, "id", session); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled Save: %v", err)
	}
	if got, err := store.Get(canceled, "id"); got != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("canceled Get: got session %t, error %v", got != nil, err)
	}
	if err := store.Delete(canceled, "id"); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled Delete: %v", err)
	}
	*session.DPoPKey() = ecdsa.PrivateKey{}
	if err := store.Save(ctx, "id", session); err == nil {
		t.Error("Save accepted a damaged DPoP key")
	}
	if got, err := store.Get(ctx, "id"); err != nil || got.AccessToken != "private-access" {
		t.Fatalf("failed operation changed the stored session: %v", err)
	}
}

func TestMemorySessionStoreConcurrentAccess(t *testing.T) {
	var store MemorySessionStore
	ctx := t.Context()
	session := authenticatedSession(t)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if err := session.DPoPNonces().Set("https://pds.example", "pds-nonce"); err != nil {
				t.Error(err)
			}
			if err := store.Save(ctx, "shared", session); err != nil {
				t.Error(err)
			}
			got, err := store.Get(ctx, "shared")
			if err == nil {
				if !got.DPoPKey().Equal(session.DPoPKey()) || got.AccessToken != session.AccessToken {
					t.Error("inconsistent session snapshot")
				}
				got.AuthorizationContext.AuthorizationServer.ScopesSupported[0] = "changed"
			} else if !errors.Is(err, ErrSessionNotFound) {
				t.Error(err)
			}
			if err := store.Delete(ctx, "shared"); err != nil && !errors.Is(err, ErrSessionNotFound) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

func TestMemorySessionStoreRefreshRevision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		store := NewMemorySessionStore()
		original := authenticatedSession(t)
		if err := store.Save(ctx, "id", original); err != nil {
			t.Fatal(err)
		}
		release := make(chan struct{})
		first := make(chan error, 1)
		go func() {
			first <- store.Refresh(ctx, "id", original, func(context.Context, *model.Session) (*model.Session, error) {
				<-release
				return nil, errors.New("old grant failed")
			})
		}()
		synctest.Wait()
		replacement := authenticatedSession(t)
		replacement.RefreshToken = "replacement"
		if err := store.Save(ctx, "id", replacement); err != nil {
			t.Fatal(err)
		}
		second := make(chan error, 1)
		var refreshed *model.Session
		go func() {
			second <- store.Refresh(ctx, "id", replacement, func(_ context.Context, current *model.Session) (*model.Session, error) {
				if current.RefreshToken != "replacement" || !current.DPoPKey().Equal(replacement.DPoPKey()) {
					return nil, errors.New("refreshed the wrong revision")
				}
				current.RefreshToken = "rotated"
				refreshed = current
				return current, nil
			})
		}()
		synctest.Wait()
		if refreshed != nil {
			t.Error("overlapping refreshes for the same ID")
		}
		close(release)
		if err := <-first; !errors.Is(err, ErrSessionChanged) {
			t.Errorf("superseded refresh: %v", err)
		}
		if err := <-second; err != nil || refreshed == nil {
			t.Fatalf("new revision inherited the old refresh outcome: %v", err)
		}
		refreshed.RefreshToken = "changed"
		if got, err := store.Get(ctx, "id"); err != nil || got.RefreshToken != "rotated" {
			t.Errorf("did not commit an independent snapshot: %v", err)
		}
		if err := store.Save(ctx, "id", replacement); !errors.Is(err, ErrSessionChanged) {
			t.Errorf("stale Save restored a spent refresh token: %v", err)
		}
	})
}

func TestMemorySessionStoreRejectsStaleSnapshotsAcrossRotations(t *testing.T) {
	ctx := t.Context()
	store := NewMemorySessionStore()
	original := authenticatedSession(t)
	if err := store.Save(ctx, "id", original); err != nil {
		t.Fatal(err)
	}
	var stale []*model.Session
	for _, token := range []string{"rt2", "rt3"} {
		current, err := store.Get(ctx, "id")
		if err != nil {
			t.Fatal(err)
		}
		stale = append(stale, current)
		err = store.Refresh(ctx, "id", current, func(_ context.Context, latest *model.Session) (*model.Session, error) {
			latest.AccessToken = "access-" + token
			latest.RefreshToken = token
			return latest, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, snapshot := range append(stale, original) {
		if err := store.Save(ctx, "id", snapshot); !errors.Is(err, ErrSessionChanged) {
			t.Errorf("stale Save: %v, want ErrSessionChanged", err)
		}
		err := store.Refresh(ctx, "id", snapshot, func(context.Context, *model.Session) (*model.Session, error) {
			return nil, errors.New("stale caller reserved the current token")
		})
		if err != nil {
			t.Errorf("late rejection of an older access token: %v", err)
		}
	}
	got, err := store.Get(ctx, "id")
	if err != nil || got.RefreshToken != "rt3" || got.AccessToken != "access-rt3" {
		t.Errorf("a stale snapshot replaced the latest credentials: %v", err)
	}
}

func TestMemorySessionStoreSaveRejectsCredentialChanges(t *testing.T) {
	ctx := t.Context()
	store := NewMemorySessionStore()
	session := authenticatedSession(t)
	if err := store.Save(ctx, "id", session); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*model.Session){
		"access token":  func(s *model.Session) { s.AccessToken = "other-access" },
		"refresh token": func(s *model.Session) { s.RefreshToken = "other-refresh" },
		"expiry":        func(s *model.Session) { s.AccessTokenExpiresAt = time.Time{} },
		"lifetime":      func(s *model.Session) { s.AccessTokenLifetime = 0 },
		"scope":         func(s *model.Session) { s.Scope = "atproto transition:generic" },
	} {
		t.Run(name, func(t *testing.T) {
			snapshot := *session
			change(&snapshot)
			if err := store.Save(ctx, "id", &snapshot); !errors.Is(err, ErrSessionChanged) {
				t.Errorf("uncoordinated Save: %v, want ErrSessionChanged", err)
			}
		})
	}
}

func TestMemorySessionStoreRefreshCleanup(t *testing.T) {
	ctx := t.Context()
	store := NewMemorySessionStore()
	never := func(context.Context, *model.Session) (*model.Session, error) {
		t.Error("unexpected refresh callback")
		return nil, nil
	}
	session := authenticatedSession(t)
	if err := store.Refresh(ctx, "id", session, never); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("missing session: %v", err)
	}
	if err := store.Save(ctx, "id", session); err != nil {
		t.Fatal(err)
	}
	if err := store.Refresh(ctx, "id", authenticatedSession(t), never); !errors.Is(err, ErrSessionChanged) {
		t.Errorf("a stale login was able to start a refresh: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := store.Refresh(canceled, "id", session, never); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled refresh: %v", err)
	}
	if err := store.Refresh(ctx, "id", session, nil); err == nil {
		t.Error("accepted a nil refresh callback")
	}
	for _, tc := range []struct {
		name    string
		refresh RefreshFunc
		wantErr bool
	}{
		{"panic", func(context.Context, *model.Session) (*model.Session, error) { panic("interrupted") }, true},
		{"invalid snapshot", func(context.Context, *model.Session) (*model.Session, error) { return &model.Session{}, nil }, true},
		{"no change", func(_ context.Context, current *model.Session) (*model.Session, error) {
			current.RefreshToken = "unsaved"
			return nil, nil
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := authenticatedSession(t)
			if err := store.Save(ctx, "id", session); err != nil {
				t.Fatal(err)
			}
			if err := store.Refresh(ctx, "id", session, tc.refresh); (err != nil) != tc.wantErr {
				t.Errorf("Refresh error = %v, want error %t", err, tc.wantErr)
			}
			got, err := store.Get(ctx, "id")
			if tc.wantErr {
				if got != nil || !errors.Is(err, model.ErrRefreshUncertain) {
					t.Error("interrupted rotation left credentials available")
				}
				if err := store.Refresh(ctx, "id", session, never); !errors.Is(err, model.ErrRefreshUncertain) {
					t.Errorf("expected a blocked refresh: %v", err)
				}
				if err := store.UpdatePDSNonce(ctx, "id", session, "late"); !errors.Is(err, model.ErrRefreshUncertain) {
					t.Errorf("expected a blocked nonce update: %v", err)
				}
			} else if err != nil || got.RefreshToken != session.RefreshToken {
				t.Errorf("unexpected credential change: %v", err)
			}
			if len(store.refreshing) != 0 {
				t.Error("refresh reservation was not released")
			}
		})
	}
}

func TestUpdatePDSNonceChecksLogin(t *testing.T) {
	ctx := t.Context()
	var store PDSNonceStore = NewMemorySessionStore()
	original := authenticatedSession(t)
	if err := store.Save(ctx, "id", original); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdatePDSNonce(ctx, "id", original, "first"); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := store.UpdatePDSNonce(canceled, "id", original, "canceled"); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled update: %v", err)
	}
	if err := store.UpdatePDSNonce(ctx, "id", original, "invalid nonce"); err == nil {
		t.Error("accepted an invalid nonce")
	}
	changed := *original
	changed.AuthorizationContext.Identity.PDS = "https://other.example"
	for _, expected := range []*model.Session{nil, &changed, authenticatedSession(t)} {
		if err := store.UpdatePDSNonce(ctx, "id", expected, "wrong"); !errors.Is(err, ErrSessionChanged) {
			t.Errorf("changed login: %v", err)
		}
	}
	got, err := store.Get(ctx, "id")
	if err != nil {
		t.Fatal(err)
	}
	pds := original.AuthorizationContext.Identity.PDS
	if nonce, _ := got.DPoPNonces().Get(pds); nonce != "first" {
		t.Error("failed update changed the stored nonce")
	}
	if nonce, _ := original.DPoPNonces().Get(pds); nonce != "" {
		t.Error("modified the caller's snapshot")
	}
	if err := store.Delete(ctx, "id"); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdatePDSNonce(ctx, "id", original, "late"); !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("update after logout: %v", err)
	}
	if _, err := store.Get(ctx, "id"); !errors.Is(err, ErrSessionNotFound) {
		t.Error("nonce update restored a deleted session")
	}
}

func TestUpdatePDSNonceDuringAndAfterRotation(t *testing.T) {
	ctx := t.Context()
	store := NewMemorySessionStore()
	original := authenticatedSession(t)
	if err := store.Save(ctx, "id", original); err != nil {
		t.Fatal(err)
	}
	pds := original.AuthorizationContext.Identity.PDS
	token := original.AuthorizationContext.AuthorizationServer.TokenEndpoint
	err := store.Refresh(ctx, "id", original, func(ctx context.Context, next *model.Session) (*model.Session, error) {
		next.AccessToken, next.RefreshToken = "new-access", "new-refresh"
		if err := next.DPoPNonces().Set(token, "new-auth-nonce"); err != nil {
			return nil, err
		}
		// Simulate two PDS responses after the refresh snapshot was taken.
		for _, nonce := range []string{"first", "second"} {
			if err := store.UpdatePDSNonce(ctx, "id", original, nonce); err != nil {
				return nil, err
			}
		}
		return next, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		got, err := store.Get(ctx, "id")
		if err != nil || got.AccessToken != "new-access" || got.RefreshToken != "new-refresh" {
			t.Fatalf("lost rotated credentials: %v", err)
		}
		if nonce, _ := got.DPoPNonces().Get(token); nonce != "new-auth-nonce" {
			t.Error("replaced the authorization server nonce")
		}
		if nonce, _ := got.DPoPNonces().Get(pds); nonce != want {
			t.Errorf("PDS nonce = %q, want %q", nonce, want)
		}
	}
	check("second")
	if err := store.UpdatePDSNonce(ctx, "id", original, "late"); err != nil {
		t.Fatal(err)
	}
	check("late")
}

func TestRefreshKeepsTokenNonceOnSharedOrigin(t *testing.T) {
	ctx := t.Context()
	store := NewMemorySessionStore()
	s := authenticatedSession(t)
	s.AuthorizationContext.Identity.PDS = "https://AUTH.example:0443"
	if err := store.Save(ctx, "id", s); err != nil {
		t.Fatal(err)
	}
	token := s.AuthorizationContext.AuthorizationServer.TokenEndpoint
	err := store.Refresh(ctx, "id", s, func(ctx context.Context, next *model.Session) (*model.Session, error) {
		if err := store.UpdatePDSNonce(ctx, "id", s, "earlier-pds"); err != nil {
			return nil, err
		}
		next.AccessToken = "rotated"
		return next, next.DPoPNonces().Set(token, "latest-token")
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, "id")
	if err != nil || got.AccessToken != "rotated" {
		t.Fatalf("lost rotation: %v", err)
	}
	if nonce, err := got.DPoPNonces().Get(token); err != nil || nonce != "latest-token" {
		t.Errorf("shared nonce = %q, %v, want latest-token", nonce, err)
	}
}
