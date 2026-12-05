package model

import (
	"slices"
	"strings"
	"testing"
)

func TestParseDIDDocumentPreservesClaims(t *testing.T) {
	doc, err := ParseDIDDocument([]byte(`{
		"@context": ["https://www.w3.org/ns/did/v1"],
		"id": "did:web:alice.example.com",
		"alsoKnownAs": ["https://alice.example.com", "at://not a handle"],
		"service": [{
			"id": "#atproto_pds",
			"type": "AtprotoPersonalDataServer",
			"serviceEndpoint": "not a URL"
		}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate("did:web:alice.example.com"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"https://alice.example.com", "at://not a handle"}; !slices.Equal(doc.AlsoKnownAs, want) {
		t.Errorf("alsoKnownAs = %v, want %v", doc.AlsoKnownAs, want)
	}
	want := []DIDService{{ID: "#atproto_pds", Type: "AtprotoPersonalDataServer", ServiceEndpoint: "not a URL"}}
	if !slices.Equal(doc.Service, want) {
		t.Errorf("service = %+v, want %+v", doc.Service, want)
	}
}

func TestParseDIDDocumentRejectsInvalidInput(t *testing.T) {
	for _, data := range []string{`{"id":`, `{"id":123}`, `[]`, `null`} {
		if doc, err := ParseDIDDocument([]byte(data)); doc != nil || err == nil {
			t.Errorf("ParseDIDDocument(%q) = (%+v, %v), want nil document and an error", data, doc, err)
		}
	}
}

func TestDIDDocumentValidateID(t *testing.T) {
	for _, tt := range []struct {
		name        string
		data        string
		expectedDID string
		wantErr     string
	}{
		{"DID only", `{"id":"did:web:alice.example.com"}`, "did:web:alice.example.com", ""},
		{"other DID method", `{"id":"did:example:alice"}`, "did:example:alice", ""},
		{"missing ID", `{}`, "", "invalid DID"},
		{"invalid ID despite matching", `{"id":"not-a-did"}`, "not-a-did", "invalid DID"},
		{"different DID", `{"id":"did:web:alice.example.com"}`, "did:web:bob.example.com", "does not match"},
		{"comparison is case-sensitive", `{"id":"did:web:Alice.example.com"}`, "did:web:alice.example.com", "does not match"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			doc, err := ParseDIDDocument([]byte(tt.data))
			if err != nil {
				t.Fatal(err)
			}
			err = doc.Validate(tt.expectedDID)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate(%q) returned an unexpected error: %v", tt.expectedDID, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Validate(%q) error = %v, want error containing %q", tt.expectedDID, err, tt.wantErr)
			}
		})
	}
}
