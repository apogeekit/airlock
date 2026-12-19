package commons

import (
	"errors"
	"slices"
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

// NormalizeNSID validates an XRPC Lexicon ID, folding only its reversed
// domain name to lowercase. See https://atproto.com/specs/nsid.
func NormalizeNSID(nsid string) (string, error) {
	dot := strings.LastIndexByte(nsid, '.')
	if dot < 1 || dot > maxDNSNameLength {
		return "", errors.New("invalid NSID authority")
	}
	authority, name := nsid[:dot], nsid[dot+1:]
	labels := strings.Split(authority, ".")
	slices.Reverse(labels)
	if err := ValidateHandle(strings.Join(labels, ".")); err != nil {
		return "", errors.New("invalid NSID authority")
	}
	if len(name) == 0 || len(name) > 63 || !unicode.IsLetter(rune(name[0])) {
		return "", errors.New("invalid NSID name")
	}
	for _, r := range name {
		if !isASCIIAlphanumeric(r) {
			return "", errors.New("invalid NSID name")
		}
	}
	return strings.ToLower(authority) + "." + name, nil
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
	return IsAllowedHandleTLDWithPolicy(tld, false)
}

// IsAllowedHandleTLDWithPolicy optionally admits the test TLD for development.
func IsAllowedHandleTLDWithPolicy(tld string, allowTestHandles bool) bool {
	switch tld {
	case "alt", "arpa", "example", "internal", "invalid", "local", "localhost", "onion":
		return false
	case "test":
		return allowTestHandles
	default:
		return true
	}
}

func isASCIIAlphanumeric(char rune) bool {
	return char <= unicode.MaxASCII && (unicode.IsLetter(char) || unicode.IsDigit(char))
}
