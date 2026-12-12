package commons

import (
	"errors"
	"os"
	"strings"
	"unicode"
)

// ValidateDID checks general AT Protocol DID identifier syntax for any method.
func ValidateDID(did string) error {
	if len(did) > 2048 {
		return errors.New("DID exceeds 2048 characters")
	}

	remainder, ok := strings.CutPrefix(did, didPrefix)
	if !ok {
		return errors.New("DID must start with lowercase did:")
	}
	method, identifier, ok := strings.Cut(remainder, ":")
	if !ok || method == "" || identifier == "" {
		return errors.New("DID must contain a nonempty method and identifier")
	}
	for _, char := range method {
		if char > unicode.MaxASCII || !unicode.IsLower(char) {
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

// ValidateHandle checks AT Protocol handle syntax and accepts mixed case.
// A validated handle can be converted to lowercase for its canonical form.
func ValidateHandle(handle string) error {
	if len(handle) > maxDNSNameLength {
		return errors.New("handle exceeds 253 characters")
	}

	labels := strings.Split(handle, ".")
	if len(labels) < 2 {
		return errors.New("handle must contain at least two labels")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("handle labels must contain between 1 and 63 characters")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("handle labels must start and end with a letter or digit")
		}
		for _, char := range label {
			if !isASCIIAlphanumeric(char) && char != '-' {
				return errors.New("handle labels may contain only ASCII letters, digits, and hyphens")
			}
		}
	}

	finalLabel := labels[len(labels)-1]
	if !unicode.IsLetter(rune(finalLabel[0])) {
		return errors.New("the final handle label must start with an ASCII letter")
	}
	return nil
}

// HandleTLD returns the lowercase final label of a validated handle.
func HandleTLD(handle string) string {
	return strings.ToLower(handle[strings.LastIndexByte(handle, '.')+1:])
}

// IsAllowedHandleTLD checks the lowercase final label of a validated handle.
// https://atproto.com/specs/handle#additional-non-syntax-restrictions
func IsAllowedHandleTLD(tld string) bool {
	switch tld {
	case "alt", "arpa", "example", "internal", "invalid", "local", "localhost", "onion":
		return false
	case "test":
		env := os.Getenv("APP_ENV")
		return env == "development" || env == "test"
	default:
		return true
	}
}

func isASCIIAlphanumeric(char rune) bool {
	return char <= unicode.MaxASCII && (unicode.IsLetter(char) || unicode.IsDigit(char))
}
