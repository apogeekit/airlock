package model

import (
	"errors"
	"strings"
)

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
