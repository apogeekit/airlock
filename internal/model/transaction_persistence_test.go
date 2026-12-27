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
	if got.Flow != FlowSignIn || !reflect.DeepEqual(got.AuthorizationContext, tx.AuthorizationContext) ||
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

func TestTransactionCipherSignup(t *testing.T) {
	server, err := ParseAuthorizationServerMetadata([]byte(authorizationServerMetadataDocument))
	if err != nil {
		t.Fatal(err)
	}
	server.PromptValuesSupported = []string{"create"}
	client := &ClientMetadata{
		ClientID: "https://client.example/metadata", RedirectURIs: []string{"https://client.example/callback"},
		Scope: "atproto", JWKS: JWKS{Keys: []JWK{{Kid: "key"}}},
	}
	tx, err := NewSignupTransaction(*server, client, client.Scope)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewTransactionCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := c.Seal("browser", tx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Open("browser", tx.State, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if got.Flow != FlowSignUp || got.AuthorizationContext.Identity != (Identity{}) ||
		!reflect.DeepEqual(got.AuthorizationContext.AuthorizationServer, *server) ||
		got.PKCE != tx.PKCE || !got.DPoPKey().Equal(tx.DPoPKey()) || got.State != tx.State {
		t.Fatal("signup lost flow, issuer or transaction bindings")
	}
	for _, id := range []Identity{{DID: "did:web:alice.example.com"}, {PDS: "https://pds.example"}, {Handle: Handle{name: "alice.example.com"}}} {
		tx.AuthorizationContext.Identity = id
		if _, err := c.Seal("browser", tx); err == nil {
			t.Fatal("accepted an account binding on a pending signup")
		}
	}
}

func TestTransactionCipherLegacySignIn(t *testing.T) {
	tx, _ := sessionInputs(t)
	c, err := NewTransactionCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := c.Seal("browser", tx)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := c.associatedData("browser", tx.State)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := c.aead.Open(nil, nil, sealed, binding)
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]json.RawMessage
	if err := json.Unmarshal(plaintext, &record); err != nil {
		t.Fatal(err)
	}
	if string(record["version"]) != "1" || string(record["flow"]) != `"signin"` {
		t.Fatal("sign-in must remain readable by version 1 instances")
	}
	delete(record, "flow")
	for _, handle := range []string{`"alice.example.com"`, `""`} {
		record["handle"] = json.RawMessage(handle)
		legacy, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.Open("browser", tx.State, c.aead.Seal(nil, nil, legacy, binding))
		if err != nil || got.Flow != FlowSignIn || got.AuthorizationContext.Identity.DID != tx.AuthorizationContext.Identity.DID {
			t.Fatalf("restoring version 1 sign-in: %v", err)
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
		{"unknown flow", func(r *transactionRecord) { r.Flow = "other" }, false},
		{"missing flow", func(r *transactionRecord) { r.Version, r.Flow = 2, "" }, false},
		{"signup with identity", func(r *transactionRecord) { r.Version, r.Flow = 2, FlowSignUp }, false},
		{"signin missing handle", func(r *transactionRecord) { r.Handle = "" }, false},
		{"signin missing DID", func(r *transactionRecord) { r.DID = "" }, false},
		{"signin missing PDS", func(r *transactionRecord) { r.PDS = "" }, false},
		{"legacy without DID", func(r *transactionRecord) { r.Version, r.Flow, r.DID = 1, "", "" }, false},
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
		func(p *AuthorizationTransaction) { p.Flow = "" },
		func(p *AuthorizationTransaction) { p.Flow = "unknown" },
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
