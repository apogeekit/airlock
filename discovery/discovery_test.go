package discovery_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/apogeekit/airlock/discovery"
)

func TestCanceledDiscovery(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := discovery.Discover(ctx, "alice.example.com"); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled discovery returned %v", err)
	}
}

// TestLiveDiscovery exercises only public DNS and metadata endpoints.
func TestLiveDiscovery(t *testing.T) {
	handle := os.Getenv("AIRLOCK_TEST_HANDLE")
	if handle == "" {
		t.Skip("set AIRLOCK_TEST_HANDLE to exercise public discovery")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	result, err := discovery.Discover(ctx, handle)
	if err != nil {
		t.Fatal(err)
	}
	if result.Identity.Handle == "" || result.Identity.DID == "" || result.Identity.PDS == "" || result.AuthorizationServer.Issuer == "" {
		t.Fatal("incomplete discovery result")
	}
	t.Logf("%s → %s → %s → %s", result.Identity.Handle, result.Identity.DID, result.Identity.PDS, result.AuthorizationServer.Issuer)
}
