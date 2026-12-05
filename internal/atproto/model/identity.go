package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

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
	if err := ValidateDID(d.ID); err != nil {
		return fmt.Errorf("invalid DID document ID: %w", err)
	}
	if d.ID != expectedDID {
		return fmt.Errorf("DID document ID %q does not match expected DID %q", d.ID, expectedDID)
	}
	return nil
}

// ValidateDID checks general AT Protocol DID identifier syntax for any method.
func ValidateDID(did string) error {
	if len(did) > 2048 {
		return errors.New("DID exceeds 2048 characters")
	}

	remainder, ok := strings.CutPrefix(did, "did:")
	if !ok {
		return errors.New("DID must start with lowercase did:")
	}
	method, identifier, ok := strings.Cut(remainder, ":")
	if !ok || method == "" || identifier == "" {
		return errors.New("DID must contain a nonempty method and identifier")
	}
	for _, char := range method {
		if char < 'a' || char > 'z' {
			return errors.New("DID method must contain only lowercase ASCII letters")
		}
	}

	last := identifier[len(identifier)-1]
	if last == ':' || last == '%' {
		return errors.New("DID identifier must end with an ASCII letter, digit, period, underscore, or hyphen")
	}
	// General syntax validation may defer percent-escape checks to resolution.
	for _, char := range identifier {
		if !isASCIIAlphanumeric(char) && !strings.ContainsRune("._:%-", char) {
			return errors.New("DID identifier contains an invalid character")
		}
	}
	return nil
}

func isASCIIAlphanumeric(char rune) bool {
	return char >= 'a' && char <= 'z' ||
		char >= 'A' && char <= 'Z' ||
		char >= '0' && char <= '9'
}
