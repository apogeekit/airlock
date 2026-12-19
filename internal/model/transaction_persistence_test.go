package model

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"
)

func TestTransactionCipherRoundTrip(t *testing.T) {
	tx, _ := sessionInputs(t)
	handle, err := NewHandle("Alice.Example.com")
	if err != nil {
		t.Fatal(err)
	}
	server, err := ParseAuthorizationServerMetadata([]byte(authorizationServerMetadataDocument))
	if err != nil {
		t.Fatal(err)
	}
	server.RequireRequestURIRegistration = new(true)
	tx.AuthorizationContext.Identity.Handle = handle
	tx.AuthorizationContext.AuthorizationServer = *server
	if err := tx.DPoPNonces().Set(server.TokenEndpoint, "private-other-port"); err != nil {
		t.Fatal(err)
	}

	key := make([]byte, 32)
	rand.Read(key)
	writer, err := NewTransactionCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	const browserID = "private-browser-id"
	sealed, err := writer.Seal(browserID, tx)
	if err != nil {
		t.Fatal(err)
	}
	again, err := writer.Seal(browserID, tx)
	if err != nil || bytes.Equal(sealed, again) {
		t.Fatalf("expected fresh ciphertext: %v", err)
	}
	if err := tx.DPoPNonces().Set(server.TokenEndpoint, "changed"); err != nil {
		t.Fatal(err)
	}
	reader, err := NewTransactionCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.Open(browserID, tx.State, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.AuthorizationContext, tx.AuthorizationContext) ||
		got.ClientID != tx.ClientID || got.ClientSigningKeyID != tx.ClientSigningKeyID ||
		got.RedirectURI != tx.RedirectURI || got.Scope != tx.Scope || got.PKCE != tx.PKCE ||
		got.State != tx.State || !got.ExpiresAt.Equal(tx.ExpiresAt) ||
		!got.DPoPKey().Equal(tx.DPoPKey()) {
		t.Fatal("restored transaction lost authorization context, credentials, key binding or expiry")
	}
	for target, want := range map[string]string{
		"https://auth.example": "private-nonce",
		server.TokenEndpoint:   "private-other-port",
	} {
		nonce, err := got.DPoPNonces().Get(target)
		if err != nil || nonce != want {
			t.Error("restored transaction lost a per-origin nonce")
		}
	}
}

func TestTransactionCipherRejectsSwapsAndTampering(t *testing.T) {
	tx, _ := sessionInputs(t)
	tx.State = "bc"
	key := make([]byte, 32)
	rand.Read(key)
	transactionCipher, err := NewTransactionCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := transactionCipher.Seal("a", tx)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	for _, test := range []struct {
		name, browserID, state string
		sealed                 []byte
	}{
		{"wrong browser", "other", "bc", sealed},
		{"wrong state", "a", "other", sealed},
		{"ambiguous concatenation", "ab", "c", sealed},
		{"tampered", "a", "bc", tampered},
		{"truncated", "a", "bc", sealed[:10]},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got, err := transactionCipher.Open(test.browserID, test.state, test.sealed); err == nil || got != nil {
				t.Fatal("unexpectedly opened transaction")
			}
		})
	}
	sessionCipher, err := NewSessionCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := sessionCipher.Open("a", sealed); err == nil || got != nil {
		t.Fatal("transaction ciphertext opened as a session")
	}
}

func TestTransactionCipherRejectsIncompleteAndExpiredRecords(t *testing.T) {
	tx, _ := sessionInputs(t)
	key := make([]byte, 32)
	rand.Read(key)
	transactionCipher, err := NewTransactionCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	const browserID = "browser"
	sealed, err := transactionCipher.Seal(browserID, tx)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := transactionCipher.associatedData(browserID, tx.State)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := transactionCipher.aead.Open(nil, nil, sealed, binding)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*transactionRecord)
		expiry bool
	}{
		{"version", func(r *transactionRecord) { r.Version++ }, false},
		{"missing verifier", func(r *transactionRecord) { r.PKCE.Verifier = "" }, false},
		{"missing key", func(r *transactionRecord) { r.DPoPKey = nil }, false},
		{"missing expiry", func(r *transactionRecord) { r.ExpiresAt = time.Time{} }, false},
		{"expired", func(r *transactionRecord) { r.ExpiresAt = time.Now().Add(-time.Minute) }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var record transactionRecord
			if err := json.Unmarshal(plaintext, &record); err != nil {
				t.Fatal(err)
			}
			test.mutate(&record)
			modified, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			sealed := transactionCipher.aead.Seal(nil, nil, modified, binding)
			if got, err := transactionCipher.Open(browserID, tx.State, sealed); got != nil || err == nil ||
				errors.Is(err, ErrLoginNotFound) != test.expiry {
				t.Fatalf("unexpected result opening unusable record: %v", err)
			}
		})
	}
	tx.ExpiresAt = time.Now().Add(-time.Minute)
	if sealed, err := transactionCipher.Seal(browserID, tx); sealed != nil || !errors.Is(err, ErrLoginNotFound) {
		t.Fatalf("unexpected result sealing expired transaction: %v", err)
	}
}

func TestTransactionCipherRequiresCompleteLogin(t *testing.T) {
	if _, err := NewTransactionCipher(nil); err == nil {
		t.Fatal("accepted missing key")
	}
	key := make([]byte, 32)
	rand.Read(key)
	c, err := NewTransactionCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	tx, _ := sessionInputs(t)
	sealed, err := c.Seal("browser", tx)
	if err != nil {
		t.Fatal(err)
	}
	rand.Read(key)
	other, err := NewTransactionCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := other.Open("browser", tx.State, sealed); err == nil || got != nil {
		t.Fatal("opened with a different key")
	}
	for _, browser := range []string{"", " \t"} {
		if _, err := c.Seal(browser, tx); err == nil {
			t.Fatal("accepted empty browser ID")
		}
	}
	for _, change := range []func(*AuthorizationTransaction){
		func(p *AuthorizationTransaction) { p.dpopKey = nil },
		func(p *AuthorizationTransaction) { p.dpopNonces = nil },
		func(p *AuthorizationTransaction) { p.ClientSigningKeyID = "" },
		func(p *AuthorizationTransaction) { p.PKCE.Verifier = "changed" },
		func(p *AuthorizationTransaction) { p.State = "" },
	} {
		bad := *tx
		change(&bad)
		if _, err := c.Seal("browser", &bad); err == nil {
			t.Fatal("accepted an incomplete login")
		}
	}
	ordinary, err := json.Marshal(tx)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{tx.PKCE.Verifier, tx.State, "private-nonce"} {
		if bytes.Contains(ordinary, []byte(secret)) || bytes.Contains(sealed, []byte(secret)) ||
			bytes.Contains([]byte(fmt.Sprintf("%+v %#v", *tx, tx)), []byte(secret)) {
			t.Fatal("login secret in JSON, logs or ciphertext")
		}
	}
}
