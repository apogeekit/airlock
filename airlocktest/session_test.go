package airlocktest_test

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/apogeekit/airlock/airlocktest"
	"github.com/apogeekit/airlock/storage"
)

func TestNewSession(t *testing.T) {
	first, second := airlocktest.NewSession(t), airlocktest.NewSession(t)
	if !first.CanRefresh() || first.IsAccessTokenExpired(time.Now()) {
		t.Fatal("expected a current, refreshable session")
	}
	if first.SameLogin(second) || first.DPoPKey().Equal(second.DPoPKey()) {
		t.Fatal("two calls shared a login or proof key")
	}
	origin := first.AuthorizationContext.Identity.PDS
	if err := first.DPoPNonces().Set(origin, "changed"); err != nil {
		t.Fatal(err)
	}
	if nonce, err := second.DPoPNonces().Get(origin); err != nil || nonce == "changed" {
		t.Fatalf("second session shared nonce state or failed to read it: %v", err)
	}

	key := make([]byte, 32)
	rand.Read(key)
	cipher, err := storage.NewSessionCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := cipher.Seal("test", first)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := cipher.Open("test", sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !first.SameLogin(restored) || first.AccessToken != restored.AccessToken || first.RefreshToken != restored.RefreshToken {
		t.Fatal("session did not survive storage")
	}
	if nonce, err := restored.DPoPNonces().Get(origin); err != nil || nonce != "changed" {
		t.Fatal("session lost its nonce during storage", err)
	}
}
