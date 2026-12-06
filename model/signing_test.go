package model

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"testing"
)

func TestPublicJWK(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	publicKeySEC1, err := privateKey.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("encode public key: %v", err)
	}
	original := bytes.Clone(publicKeySEC1)
	got, err := PublicJWK(publicKeySEC1)
	if err != nil {
		t.Fatalf("PublicJWK: %v", err)
	}
	if !bytes.Equal(publicKeySEC1, original) {
		t.Fatal("PublicJWK mutated its input")
	}

	x, err := base64.RawURLEncoding.DecodeString(got.X)
	if err != nil {
		t.Fatalf("decode X: %v", err)
	}
	y, err := base64.RawURLEncoding.DecodeString(got.Y)
	if err != nil {
		t.Fatalf("decode Y: %v", err)
	}
	if len(x) != 32 || len(y) != 32 {
		t.Fatalf("coordinate lengths = (%d, %d), want (32, 32)", len(x), len(y))
	}
	encoded := append([]byte{4}, x...)
	encoded = append(encoded, y...)
	parsed, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), encoded)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	if !privateKey.PublicKey.Equal(parsed) {
		t.Error("JWK does not match the original public key")
	}
	if got.Crv != "P-256" || got.Kty != "EC" || got.Kid != got.KeyID() {
		t.Fatalf("unexpected JWK: %+v", got)
	}
}

func TestPublicJWKInvalidKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	compressed := append([]byte{2 | (valid[64] & 1)}, valid[1:33]...)
	wrongPrefix := bytes.Clone(valid)
	wrongPrefix[0] = 5
	offCurve := make([]byte, 65)
	offCurve[0], offCurve[32], offCurve[64] = 4, 1, 1
	infinity := make([]byte, 65)
	infinity[0] = 4
	outOfRange := bytes.Clone(valid)
	for i := 1; i <= 32; i++ {
		outOfRange[i] = 0xff
	}
	tests := []struct {
		name string
		key  []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"truncated", valid[:64]},
		{"oversized", append(bytes.Clone(valid), 0)},
		{"compressed", compressed},
		{"wrong prefix", wrongPrefix},
		{"off curve", offCurve},
		{"point at infinity", infinity},
		{"SEC 1 infinity", []byte{0}},
		{"out of range coordinate", outOfRange},
	}
	for _, curve := range []elliptic.Curve{elliptic.P224(), elliptic.P384(), elliptic.P521()} {
		other, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := other.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		tests = append(tests, struct {
			name string
			key  []byte
		}{curve.Params().Name, encoded})
	}
	config := ClientConfig{BaseURL: "https://backend.example", Scope: "atproto"}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := PublicJWK(tt.key); err == nil || got != nil {
				t.Fatalf("PublicJWK = (%v, %v), want nil JWK and an error", got, err)
			}
			if got, err := NewClientMetadata(tt.key, config); err == nil || got != nil {
				t.Fatalf("NewClientMetadata = (%v, %v), want nil metadata and an error", got, err)
			}
		})
	}
}

func TestPublicJWKLeadingZeroCoordinates(t *testing.T) {
	// Derive deterministic public keys without accessing raw curve coordinates.
	foundX, foundY := false, false
	for scalar := uint64(1); scalar <= 10000 && (!foundX || !foundY); scalar++ {
		privateBytes := make([]byte, 32)
		binary.BigEndian.PutUint64(privateBytes[24:], scalar)
		key, err := ecdh.P256().NewPrivateKey(privateBytes)
		if err != nil {
			t.Fatal(err)
		}
		encoded := key.PublicKey().Bytes()
		if encoded[1] != 0 && encoded[33] != 0 {
			continue
		}
		got, err := PublicJWK(encoded)
		if err != nil {
			t.Fatalf("PublicJWK: %v", err)
		}
		wantX := base64.RawURLEncoding.EncodeToString(encoded[1:33])
		wantY := base64.RawURLEncoding.EncodeToString(encoded[33:65])
		if got.X != wantX || got.Y != wantY || got.Kid != got.KeyID() {
			t.Fatalf("unexpected JWK: %+v", got)
		}
		foundX = foundX || encoded[1] == 0
		foundY = foundY || encoded[33] == 0
	}
	if !foundX || !foundY {
		t.Fatal("did not find leading-zero coordinates")
	}
}
