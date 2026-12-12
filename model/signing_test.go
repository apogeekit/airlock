package model

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"strings"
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

func TestSignJWT(t *testing.T) {
	key, err := getSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	header := struct {
		Algorithm string `json:"alg"`
		Type      string `json:"typ"`
	}{"ES256", "JWT"}
	payload := map[string]any{
		"sub": "alice",
		"iat": 1730000000,
		"act": map[string]string{"sub": "service"},
	}
	const wantPayload = `{"act":{"sub":"service"},"iat":1730000000,"sub":"alice"}`

	token, err := SignJWT(key, header, payload)
	if err != nil {
		t.Fatalf("SignJWT: %v", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT has %d components, want 3", len(parts))
	}
	for i, want := range []string{`{"alg":"ES256","typ":"JWT"}`, wantPayload} {
		got, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			t.Fatalf("decode component %d: %v", i, err)
		}
		if string(got) != want {
			t.Errorf("component %d = %s, want %s", i, got, want)
		}
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	if len(signature) != 64 {
		t.Fatalf("signature has %d bytes, want 64", len(signature))
	}
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&key.PublicKey, digest[:], r, s) {
		t.Error("signature does not verify")
	}

	changed := base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(wantPayload, `"sub":"alice"`, `"sub":"bob"`, 1)))
	tampered := sha256.Sum256([]byte(parts[0] + "." + changed))
	if ecdsa.Verify(&key.PublicKey, tampered[:], r, s) {
		t.Error("signature verifies after changing the payload")
	}
}

func verifyES256JWT(t *testing.T, token string, key *ecdsa.PublicKey) (header, claims map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT has %d components, want 3", len(parts))
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != 64 {
		t.Fatalf("expected a 64-byte ES256 signature, got length %d and error %v", len(signature), err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
	if !ecdsa.Verify(key, digest[:], r, s) {
		t.Fatal("JWT signature does not verify")
	}
	return decodeJWTObject(t, parts[0]), decodeJWTObject(t, parts[1])
}

func decodeJWTObject(t *testing.T, encoded string) map[string]any {
	t.Helper()
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	return object
}

func TestEncodeES256SignaturePadsScalars(t *testing.T) {
	got, err := base64.RawURLEncoding.DecodeString(encodeES256Signature(big.NewInt(0xabcd), big.NewInt(0x1234)))
	if err != nil {
		t.Fatal(err)
	}
	want := [64]byte{30: 0xab, 31: 0xcd, 62: 0x12, 63: 0x34}
	if !bytes.Equal(got, want[:]) {
		t.Errorf("signature = %x, want %x", got, want)
	}
}

func TestSignJWTInvalidKey(t *testing.T) {
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), append(make([]byte, 31), 1))
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	curve := elliptic.P256()
	for _, tt := range []struct {
		name string
		key  *ecdsa.PrivateKey
	}{
		{"nil", nil},
		{"no curve", &ecdsa.PrivateKey{}},
		{"unsupported curve", p384},
		{"missing scalar", &ecdsa.PrivateKey{PublicKey: key.PublicKey}},
		{"missing coordinates", &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve}, D: key.D}},
		{"zero scalar", &ecdsa.PrivateKey{PublicKey: key.PublicKey, D: new(big.Int)}},
		{"out of range scalar", &ecdsa.PrivateKey{PublicKey: key.PublicKey, D: curve.Params().N}},
		{"off curve point", &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve, X: big.NewInt(1), Y: big.NewInt(1)}, D: key.D}},
		{"mismatched public key", &ecdsa.PrivateKey{PublicKey: key.PublicKey, D: big.NewInt(2)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := SignJWT(tt.key, map[string]string{"alg": "ES256"}, map[string]string{"sub": "alice"}); err == nil || got != "" {
				t.Fatalf("SignJWT = (%q, %v), want empty token and an error", got, err)
			}
		})
	}
}

func TestSignJWTInvalidHeader(t *testing.T) {
	key, err := getSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		header any
	}{
		{"null", nil},
		{"not an object", []string{"ES256"}},
		{"missing alg", map[string]string{"typ": "JWT"}},
		{"wrong field case", map[string]string{"ALG": "ES256"}},
		{"wrong value case", map[string]string{"alg": "es256"}},
		{"unsupported alg", map[string]string{"alg": "none"}},
		{"non-string alg", map[string]int{"alg": 256}},
		{"duplicate alg", json.RawMessage(`{"alg":"none","alg":"ES256"}`)},
		{"b64 false", map[string]any{"alg": "ES256", "b64": false}},
		{"b64 true", map[string]any{"alg": "ES256", "b64": true}},
		{"critical extension", json.RawMessage(`{"alg":"ES256","crit":["example"],"example":true}`)},
		{"empty crit", map[string]any{"alg": "ES256", "crit": []string{}}},
		{"cannot marshal", map[string]any{"alg": "ES256", "bad": make(chan int)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := SignJWT(key, tt.header, map[string]string{"sub": "alice"}); err == nil || got != "" {
				t.Fatalf("SignJWT = (%q, %v), want empty token and an error", got, err)
			}
		})
	}
}

func TestSignJWTInvalidPayload(t *testing.T) {
	key, err := getSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	header := map[string]string{"alg": "ES256"}
	for _, tt := range []struct {
		name    string
		payload any
	}{
		{"null", nil},
		{"nil map", map[string]any(nil)},
		{"string", "alice"},
		{"array", []string{"alice"}},
		{"number", 42},
		{"boolean", true},
		{"duplicate claim", json.RawMessage(`{"sub":"alice","sub":"bob"}`)},
		{"escaped duplicate claim", json.RawMessage(`{"sub":"alice","s\u0075b":"bob"}`)},
		{"cannot marshal", make(chan int)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := SignJWT(key, header, tt.payload); err == nil || got != "" {
				t.Fatalf("SignJWT = (%q, %v), want empty token and an error", got, err)
			}
		})
	}
}
