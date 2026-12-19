package identity_test

import (
	"context"
	"errors"
	"testing"

	"github.com/apogeekit/airlock/identity"
)

func TestCanceledLookups(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, resolve := identity.Resolve(ctx, "alice.example.com")
	_, handle := identity.ResolveHandle(ctx, "alice.example.com")
	_, did := identity.ResolveDID(ctx, "did:web:alice.example.com")
	for _, err := range []error{resolve, handle, did} {
		if !errors.Is(err, context.Canceled) {
			t.Errorf("canceled lookup returned %v", err)
		}
	}
}

func TestStandaloneResolutionUsesStrictPolicy(t *testing.T) {
	t.Setenv("APP_ENV", "test")
	if _, err := identity.ResolveHandle(t.Context(), "alice.test"); err == nil {
		t.Fatal("reserved handle accepted")
	}
	if _, err := identity.ResolveDID(t.Context(), "did:web:alice.test"); err == nil {
		t.Fatal("reserved DID accepted")
	}
}
