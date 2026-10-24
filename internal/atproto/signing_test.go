package atproto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"math/big"
	"testing"
)

func TestPublicJWK(t *testing.T) {
	testKid := "foo"
	testPrivateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	res, err := PublicJWK(&testPrivateKey.PublicKey, testKid)
	if err != nil {
		t.Fatal("An error occurred while testing public JWK", err)
	}

	resX, err := base64.RawURLEncoding.DecodeString(res.X)
	if err != nil {
		t.Fatalf("decode X: %v", err)
	}
	resY, err := base64.RawURLEncoding.DecodeString(res.Y)
	if err != nil {
		t.Fatalf("decode Y: %v", err)
	}
	if len(resX) != 32 || len(resY) != 32 {
		t.Fatalf("coordinate lengths = (%d, %d), want (32, 32)", len(resX), len(resY))
	}

	encoded := append([]byte{4}, resX...)
	encoded = append(encoded, resY...)
	resPublicKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), encoded)
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}

	if !testPrivateKey.PublicKey.Equal(resPublicKey) {
		t.Error("An error occurred while testing public JWK: result unexpected")
	}

	if res.Crv != "P-256" || res.Kid != testKid || res.Kty != "EC" {
		t.Error("An error occurred while testing public JWK: result unexpected")
	}
}

func TestPublicJWKInvalidKey(t *testing.T) {
	curve := elliptic.P256()
	x, y := curve.ScalarBaseMult([]byte{1})
	tests := []struct {
		name string
		key  *ecdsa.PublicKey
	}{
		{"nil key", nil},
		{"zero key", &ecdsa.PublicKey{}},
		{"nil curve", &ecdsa.PublicKey{X: x, Y: y}},
		{"nil X", &ecdsa.PublicKey{Curve: curve, Y: y}},
		{"nil Y", &ecdsa.PublicKey{Curve: curve, X: x}},
		{"nil coordinates", &ecdsa.PublicKey{Curve: curve}},
		{"off curve", &ecdsa.PublicKey{Curve: curve, X: big.NewInt(1), Y: big.NewInt(1)}},
		{"point at infinity", &ecdsa.PublicKey{Curve: curve, X: big.NewInt(0), Y: big.NewInt(0)}},
		{"negative coordinate", &ecdsa.PublicKey{Curve: curve, X: big.NewInt(-1), Y: y}},
		{"out of range coordinate", &ecdsa.PublicKey{Curve: curve, X: curve.Params().P, Y: y}},
	}
	for _, other := range []elliptic.Curve{elliptic.P224(), elliptic.P384(), elliptic.P521()} {
		x, y := other.ScalarBaseMult([]byte{1})
		tests = append(tests, struct {
			name string
			key  *ecdsa.PublicKey
		}{other.Params().Name, &ecdsa.PublicKey{Curve: other, X: x, Y: y}})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := PublicJWK(tt.key, "test")
			if err == nil {
				t.Fatal("expected an error for invalid key")
			}
			if got != nil {
				t.Fatalf("expected nil JWK, got %+v", got)
			}
		})
	}
}

func TestPublicJWKLeadingZeroCoordinates(t *testing.T) {
	curve := elliptic.P256()
	// Find deterministic points with leading-zero X and Y coordinates.
	foundX, foundY := false, false
	for scalar := int64(1); scalar <= 10000 && (!foundX || !foundY); scalar++ {
		x, y := curve.ScalarBaseMult(big.NewInt(scalar).Bytes())
		if x.BitLen() > 248 && y.BitLen() > 248 {
			continue
		}
		got, err := PublicJWK(&ecdsa.PublicKey{Curve: curve, X: x, Y: y}, "")
		if err != nil {
			t.Fatalf("PublicJWK: %v", err)
		}
		wantX := base64.RawURLEncoding.EncodeToString(x.FillBytes(make([]byte, 32)))
		wantY := base64.RawURLEncoding.EncodeToString(y.FillBytes(make([]byte, 32)))
		if got.X != wantX || got.Y != wantY || got.Kid != "" {
			t.Fatalf("unexpected JWK: %+v", got)
		}
		foundX = foundX || x.BitLen() <= 248
		foundY = foundY || y.BitLen() <= 248
	}
	if !foundX || !foundY {
		t.Fatal("did not find leading-zero coordinates")
	}
}
