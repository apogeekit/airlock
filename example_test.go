package airlock_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/apogeekit/airlock"
)

func ExampleNew() {
	// For this example only. Load a persistent key in a real deployment.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	oauth, err := airlock.New(airlock.Config{
		BaseURL:    "https://app.example.com",
		ClientName: "Example",
		SigningKey: key,
		Stores:     airlock.MemoryStores(),
	})
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /oauth/client-metadata.json", oauth.MetadataHandler())

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/oauth/client-metadata.json", nil))
	fmt.Println(w.Code, w.Header().Get("Content-Type"))
	// Output: 200 application/json
}

func ExampleLoginResult() {
	login := airlock.LoginResult{
		SessionID: "opaque-session-id",
		Account:   airlock.Account{DID: "did:web:alice.example.com", Scope: "atproto"},
	}
	fmt.Println(login.Account.DID)
	fmt.Println(login)
	// Output:
	// did:web:alice.example.com
	// LoginResult{redacted}
}

func ExampleClient_StartSignup() {
	// Supply the configured client and the browser ID from the protected form.
	start := func(w http.ResponseWriter, r *http.Request, oauth *airlock.Client, browserID string) {
		redirect, err := oauth.StartSignup(r.Context(), "https://bsky.social", browserID)
		switch {
		case errors.Is(err, airlock.ErrSignupUnsupported):
			http.Error(w, "Choose another hosting provider.", http.StatusBadRequest)
		case err != nil:
			http.Error(w, "Could not start signup.", http.StatusBadGateway)
		default:
			http.Redirect(w, r, redirect, http.StatusSeeOther)
		}
	}
	_ = start
}

func ExampleClient_GetSession() {
	// A fresh memory store simulates a restart that lost a previous login.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	oauth, err := airlock.New(airlock.Config{
		BaseURL:    "https://app.example.com",
		SigningKey: key,
		Stores:     airlock.MemoryStores(),
	})
	if err != nil {
		panic(err)
	}
	account, err := oauth.GetSession(context.Background(), "previous-session")
	switch {
	case errors.Is(err, airlock.ErrReauthenticationRequired):
		fmt.Println("Sign in again")
	case err != nil:
		fmt.Println("Session unavailable")
	default:
		fmt.Println(account.DID)
	}
	// Output: Sign in again
}
