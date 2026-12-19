package airlock_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/apogeekit/airlock"
	"github.com/apogeekit/airlock/storage"
)

func configForTest(t *testing.T) airlock.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return airlock.Config{
		BaseURL: "https://app.example.com/", ClientName: "My app",
		SigningKey: key, Stores: airlock.MemoryStores(),
	}
}

func TestMetadataHandler(t *testing.T) {
	cfg := configForTest(t)
	private, err := cfg.SigningKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	public, err := cfg.SigningKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	c, err := airlock.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SigningKey.X.SetInt64(0)
	const path = "/oauth/client-metadata.json"
	mux := http.NewServeMux()
	mux.Handle("GET "+path, c.MetadataHandler())
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Location") != "" {
		t.Fatalf("unexpected metadata response %d %v", w.Code, w.Header())
	}
	var doc struct {
		ClientID   string `json:"client_id"`
		ClientName string `json:"client_name"`
		Scope      string
		Redirects  []string `json:"redirect_uris"`
		JWKS       struct {
			Keys []struct{ X, Y, Kid, D string }
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.ClientID != "https://app.example.com"+path || doc.ClientName != cfg.ClientName ||
		doc.Scope != "atproto" || len(doc.Redirects) != 1 || doc.Redirects[0] != "https://app.example.com/oauth/callback" ||
		len(doc.JWKS.Keys) != 1 {
		t.Fatalf("unexpected metadata %s", w.Body)
	}
	key := doc.JWKS.Keys[0]
	encode := base64.RawURLEncoding.EncodeToString
	if key.Kid == "" || key.X != encode(public[1:33]) || key.Y != encode(public[33:]) ||
		key.D != "" || bytes.Contains(w.Body.Bytes(), []byte(encode(private))) {
		t.Error("metadata must advertise only the configured public point and key ID")
	}
}

func TestNewRejectsInvalidConfiguration(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*airlock.Config){
		"no base URL":      func(c *airlock.Config) { c.BaseURL = "" },
		"http":             func(c *airlock.Config) { c.BaseURL = "http://app.example.com" },
		"query":            func(c *airlock.Config) { c.BaseURL += "?key=1" },
		"port":             func(c *airlock.Config) { c.BaseURL = "https://app.example.com:443" },
		"no key":           func(c *airlock.Config) { c.SigningKey = nil },
		"incomplete key":   func(c *airlock.Config) { c.SigningKey.X = nil },
		"wrong curve":      func(c *airlock.Config) { c.SigningKey = other },
		"mismatched key":   func(c *airlock.Config) { c.SigningKey.D.SetInt64(2) },
		"missing atproto":  func(c *airlock.Config) { c.Scope = "transition:generic" },
		"negative buffer":  func(c *airlock.Config) { c.RefreshBuffer = new(-time.Second) },
		"no transactions":  func(c *airlock.Config) { c.Stores.Transactions = nil },
		"nil transactions": func(c *airlock.Config) { c.Stores.Transactions = (*storage.MemoryTransactionStore)(nil) },
		"no sessions":      func(c *airlock.Config) { c.Stores.Sessions = nil },
		"nil sessions":     func(c *airlock.Config) { c.Stores.Sessions = (*storage.MemorySessionStore)(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := configForTest(t)
			change(&cfg)
			if c, err := airlock.New(cfg); c != nil || err == nil {
				t.Error("expected a configuration error")
			}
		})
	}
}

func TestSignInOnlyStore(t *testing.T) {
	full := storage.NewMemorySessionStore()
	for _, store := range []storage.SessionStore{
		struct{ storage.SessionStore }{full},
		struct {
			storage.RefreshableSessionStore
		}{full},
		struct{ storage.PDSNonceStore }{full},
	} {
		cfg := configForTest(t)
		cfg.Stores.Sessions = store
		if c, err := airlock.New(cfg); c != nil || err == nil {
			t.Fatal("full client accepted a store with missing capabilities")
		}
		if _, err := airlock.NewSignIn(cfg); err != nil {
			t.Fatalf("sign-in client rejected a basic session store: %v", err)
		}
	}
}
