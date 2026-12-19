package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/apogeekit/airlock/internal/commons"
)

// Identity pairs a DID with its confirmed handle and the PDS origin from its DID document.
type Identity struct {
	Handle Handle
	DID    string
	PDS    string
}

// DIDDocument holds a DID and its unverified alias and service claims.
type DIDDocument struct {
	ID          string       `json:"id"`
	AlsoKnownAs []string     `json:"alsoKnownAs,omitempty"`
	Service     []DIDService `json:"service,omitempty"`
}

// DIDService is a service entry in a DID document.
type DIDService struct {
	ID              string `json:"id"`
	Type            string `json:"type"`
	ServiceEndpoint string `json:"serviceEndpoint"`
}

// ParseDIDDocument decodes a JSON document. Call Validate to check its DID.
func ParseDIDDocument(data []byte) (*DIDDocument, error) {
	var doc *DIDDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse DID document: %w", err)
	}
	if doc == nil {
		return nil, errors.New("DID document must be a JSON object")
	}
	return doc, nil
}

// Validate checks the document's DID syntax and requires an exact match with expectedDID.
func (d DIDDocument) Validate(expectedDID string) error {
	if err := commons.ValidateDID(d.ID); err != nil {
		return fmt.Errorf("invalid DID document ID: %w", err)
	}
	if d.ID != expectedDID {
		return fmt.Errorf("DID document ID %q does not match expected DID %q", d.ID, expectedDID)
	}
	return nil
}

// ClaimedHandle returns the first syntactically valid handle in alsoKnownAs.
// It does not verify that the handle resolves back to the document's DID.
func (d DIDDocument) ClaimedHandle() (Handle, error) {
	for _, alias := range d.AlsoKnownAs {
		raw, ok := strings.CutPrefix(alias, commons.ATURIPrefix)
		if !ok {
			continue
		}
		if handle, err := NewHandle(raw); err == nil {
			return handle, nil
		}
	}
	return Handle{}, errors.New("DID document has no valid claimed handle in alsoKnownAs")
}

// PDSEndpoint returns the validated HTTPS origin of the first matching PDS service.
// A matching service ID is #atproto_pds or the document's DID followed by #atproto_pds.
// An invalid endpoint on that entry is an error, even if a later entry is valid.
func (d DIDDocument) PDSEndpoint() (string, error) {
	const relativeID = "#" + commons.PDSServiceFragment
	qualifiedID := d.ID + relativeID
	for _, service := range d.Service {
		if service.Type != commons.PDSServiceType || (service.ID != relativeID && service.ID != qualifiedID) {
			continue
		}
		origin, err := commons.ParsePDSOrigin(service.ServiceEndpoint)
		if err != nil {
			return "", fmt.Errorf("invalid PDS endpoint for service %q: %w", service.ID, err)
		}
		return origin.String(), nil
	}
	return "", errors.New("DID document has no PDS service")
}
