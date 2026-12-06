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

func TestDIDDocumentClaimedHandle(t *testing.T) {
	for _, tt := range []struct {
		name    string
		aliases []string
		want    string
	}{
		{
			name:    "first syntactically valid alias",
			aliases: []string{"https://alice.com", "at://not-a-handle", "at://Alice.COM", "at://bob.com"},
			want:    "alice.com",
		},
		{
			name:    "handle URI cannot have extra components",
			aliases: []string{"at://bob.com/", "at://bob.com?x=1", "at://bob.com#id", "at://bob.com:443", "at://alice.com"},
			want:    "alice.com",
		},
		{
			name:    "syntax is independent of resolution policy",
			aliases: []string{"at://alice.invalid", "at://alice.com"},
			want:    "alice.invalid",
		},
		{name: "no aliases"},
		{name: "no handle URIs", aliases: []string{"alice.com", "https://alice.com", "at://did:plc:alice"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			doc := DIDDocument{AlsoKnownAs: tt.aliases}
			handle, err := doc.ClaimedHandle()
			if tt.want == "" {
				if handle != (Handle{}) || err == nil {
					t.Fatalf("ClaimedHandle() = (%q, %v), want an empty handle and an error", handle, err)
				}
			} else if handle.String() != tt.want || err != nil {
				t.Fatalf("ClaimedHandle() = (%q, %v), want %q", handle, err, tt.want)
			}
		})
	}
}

func TestDIDDocumentPDSEndpoint(t *testing.T) {
	const (
		did     = "did:web:alice.com"
		pdsType = "AtprotoPersonalDataServer"
	)
	relative := DIDService{ID: "#atproto_pds", Type: pdsType, ServiceEndpoint: "https://pds.alice.com"}
	qualified := DIDService{ID: did + "#atproto_pds", Type: pdsType, ServiceEndpoint: "https://pds.bob.com:8443/"}
	invalid := DIDService{ID: "#atproto_pds", Type: pdsType, ServiceEndpoint: "https://pds.alice.com/path"}
	otherDID := DIDService{ID: "did:web:bob.com#atproto_pds", Type: pdsType, ServiceEndpoint: "https://pds.bob.com"}
	unrelated := []DIDService{
		{ID: "#other", Type: pdsType},
		{ID: "#atproto_pds", Type: "OtherService"},
		{ID: did + "#other#atproto_pds", Type: pdsType},
	}
	for _, tt := range []struct {
		name     string
		services []DIDService
		want     string
		wantErr  string
	}{
		{"relative ID", []DIDService{relative}, "https://pds.alice.com", ""},
		{"fully qualified ID", []DIDService{qualified}, "https://pds.bob.com:8443", ""},
		{"different DID does not match", []DIDService{otherDID}, "", "no PDS service"},
		{"different DID is skipped", []DIDService{otherDID, relative}, "https://pds.alice.com", ""},
		{"requires matching fragment and type", append(unrelated, relative), "https://pds.alice.com", ""},
		{"first matching service wins", []DIDService{qualified, relative}, "https://pds.bob.com:8443", ""},
		{"invalid first match is not skipped", []DIDService{invalid, qualified}, "", "invalid PDS endpoint"},
		{"no matching service", unrelated, "", "no PDS service"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			doc := DIDDocument{ID: did, Service: tt.services}
			endpoint, err := doc.PDSEndpoint()
			if tt.wantErr != "" {
				if endpoint != "" || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("PDSEndpoint() = (%q, %v), want an empty endpoint and %q error", endpoint, err, tt.wantErr)
				}
			} else if endpoint != tt.want || err != nil {
				t.Fatalf("PDSEndpoint() = (%q, %v), want %q", endpoint, err, tt.want)
			}
		})
	}
}
