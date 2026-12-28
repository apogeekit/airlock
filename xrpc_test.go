package airlock_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/apogeekit/airlock"
	"github.com/apogeekit/airlock/fixtures"
)

func TestBinaryXRPCValidation(t *testing.T) {
	c, err := airlock.New(configForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	// A valid request would reach the store and fail with a missing session.
	check := func(data []byte, contentType string, err error) {
		t.Helper()
		var failure *airlock.XRPCError
		if data != nil || contentType != "" || !errors.As(err, &failure) ||
			failure.StatusCode != 0 || failure.ErrorCode != "InvalidRequest" {
			t.Errorf("expected local rejection, got %v", err)
		}
	}
	post := func(nsid, contentType string, input []byte, limit int64) {
		t.Helper()
		data, err := c.Upload(t.Context(), "id", nsid, contentType, input, limit)
		check(data, "", err)
	}
	const nsid = "com.example.upload"
	for _, limit := range []int64{math.MinInt64, -1, 0, math.MaxInt, math.MaxInt64} {
		check(c.Download(t.Context(), "id", "com.example.read", nil, limit))
		post(nsid, "image/png", []byte{1}, limit)
	}
	// The largest valid limit leaves room to read one extra byte.
	if _, _, err := c.Download(t.Context(), "id", "com.example.read", nil, math.MaxInt-1); !errors.Is(err, airlock.ErrReauthenticationRequired) {
		t.Errorf("valid download limit should reach the session store: %v", err)
	}
	if _, err := c.Upload(t.Context(), "id", nsid, "image/png", []byte{1}, math.MaxInt-1); !errors.Is(err, airlock.ErrReauthenticationRequired) {
		t.Errorf("valid upload limit should reach the session store: %v", err)
	}
	for _, invalid := range []string{
		"", "image", "image/*", "*/*", "image/png, text/html",
		"image/png\r\nX-Foo: a", "image/png; bad", "image/png; name=\"a\x00b\"",
	} {
		post(nsid, invalid, []byte{1}, 1)
	}
	if _, err := c.Upload(t.Context(), "id", nsid, "image/png;\tversion=1", []byte{1}, 1); !errors.Is(err, airlock.ErrReauthenticationRequired) {
		t.Errorf("valid media type should reach the session store: %v", err)
	}
	post(nsid, "image/png", nil, 1)
	post(nsid, "image/png", []byte{1, 2}, 1)
	for _, unsafe := range []string{"https://other.example", "com.example.read/../admin", "com.example.read?extra=1"} {
		check(c.Download(t.Context(), "id", unsafe, nil, 1))
		post(unsafe, "image/png", []byte{1}, 1)
	}
}

func TestBinaryXRPCRejectsLoopback(t *testing.T) {
	cfg := configForTest(t)
	c, err := airlock.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	c.MetadataHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/oauth/client-metadata.json", nil))
	var metadata struct {
		ClientID string `json:"client_id"`
		JWKS     struct{ Keys []struct{ Kid string } }
	}
	if err := json.Unmarshal(w.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	s := fixtures.NewSession(t)
	s.ClientID, s.ClientSigningKeyID = metadata.ClientID, metadata.JWKS.Keys[0].Kid
	s.AuthorizationContext.Identity.PDS = "https://127.0.0.1"
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err := cfg.Stores.Sessions.Save(ctx, "id", s); err != nil {
		t.Fatal(err)
	}
	check := func(err error) {
		t.Helper()
		var network *url.Error
		if !errors.As(err, &network) || !strings.Contains(network.Err.Error(), "disallowed IP address") {
			t.Errorf("expected destination rejection, got %v", err)
		}
	}
	_, _, err = c.Download(ctx, "id", "com.example.read", nil, 1)
	check(err)
	_, err = c.Upload(ctx, "id", "com.example.upload", "image/png", []byte{1}, 1)
	check(err)
}
