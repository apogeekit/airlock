package model

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSessionCipherRoundTrip(t *testing.T) {
	tx, tokens := sessionInputs(t)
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
	session, err := NewSession(tx, tokens, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	writer, err := NewSessionCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	const id = "private-session-id"
	sealed, err := writer.Seal(id, session)
	if err != nil {
		t.Fatal(err)
	}
	again, err := writer.Seal(id, session)
	if err != nil || bytes.Equal(again, sealed) {
		t.Fatalf("expected fresh ciphertext on every save: %v", err)
	}
	if err := session.DPoPNonces().Set(server.TokenEndpoint, "changed"); err != nil {
		t.Fatal(err)
	}
	// A different process should need only the application key, ID and record.
	reader, err := NewSessionCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.Open(id, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.AuthorizationContext, session.AuthorizationContext) ||
		got.ClientID != session.ClientID || got.ClientSigningKeyID != session.ClientSigningKeyID ||
		got.AccessToken != tokens.AccessToken || got.RefreshToken != tokens.RefreshToken ||
		!got.AccessTokenExpiresAt.Equal(session.AccessTokenExpiresAt) || got.AccessTokenLifetime != session.AccessTokenLifetime ||
		got.Scope != session.Scope || !got.DPoPKey().Equal(session.DPoPKey()) {
		t.Fatal("restored session lost authorization context, credentials or key binding")
	}
	for target, want := range map[string]string{
		"https://auth.example": "private-nonce",
		server.TokenEndpoint:   "private-other-port",
	} {
		if nonce, err := got.DPoPNonces().Get(target); err != nil || nonce != want {
			t.Error("restored session lost a per-origin nonce")
		}
	}
	if _, err := SignDPoPProof(got.DPoPKey(), "GET", got.AuthorizationContext.Identity.PDS, "", got.AccessToken, time.Now()); err != nil {
		t.Fatalf("could not sign with the restored key: %v", err)
	}

	ordinary, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	scalar, err := got.DPoPKey().Bytes()
	if err != nil {
		t.Fatal(err)
	}
	output := fmt.Sprintf("%s %v %#v %s", ordinary, got, *got, sealed)
	for _, secret := range []string{id, tokens.AccessToken, tokens.RefreshToken, "private-nonce", "private-other-port", base64.StdEncoding.EncodeToString(scalar)} {
		if strings.Contains(output, secret) {
			t.Fatal("credentials exposed in session formatting, ordinary JSON or ciphertext")
		}
	}
}

func TestSessionCipherRejectsInvalidRecords(t *testing.T) {
	tx, tokens := sessionInputs(t)
	session, err := NewSession(tx, tokens, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSessionCipher(nil); err == nil {
		t.Fatal("accepted a missing encryption key")
	}
	key := make([]byte, 32)
	rand.Read(key)
	c, err := NewSessionCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	const id = "private-id"
	if _, err := c.Seal("", session); err == nil {
		t.Error("sealed a session without an ID")
	}
	if _, err := c.Seal(id, &Session{}); err == nil {
		t.Error("sealed an incomplete session")
	}
	sealed, err := c.Seal(id, session)
	if err != nil {
		t.Fatal(err)
	}
	rand.Read(key)
	other, err := NewSessionCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	for _, tc := range []struct {
		name   string
		cipher *SessionCipher
		id     string
		data   []byte
	}{
		{"different ID", c, "private-other", sealed},
		{"different key", other, id, sealed},
		{"tampered", c, id, tampered},
		{"truncated", c, id, sealed[:1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := tc.cipher.Open(tc.id, tc.data); got != nil || err == nil || strings.Contains(err.Error(), "private-") {
				t.Fatal("expected a safe error and no session")
			}
		})
	}
}
