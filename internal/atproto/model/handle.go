package model

import (
	"errors"
	"os"
	"strings"
)

const (
	handleTXTNamePrefix = "_atproto."
	maxDNSNameLength    = 253
)

// Handle represents an AT Protocol handle in its canonical lowercase form.
type Handle struct {
	name string
}

// NewHandle validates the handle syntax and canonicalizes the name.
func NewHandle(raw string) (Handle, error) {
	if err := ValidateHandle(raw); err != nil {
		return Handle{}, err
	}
	return Handle{name: strings.ToLower(raw)}, nil
}

func (h Handle) String() string {
	return h.name
}

func (h Handle) TLD() string {
	return h.name[strings.LastIndexByte(h.name, '.')+1:]
}

// ValidateHandle checks AT Protocol handle syntax and accepts mixed case.
// A validated handle can be converted to lowercase for its canonical form.
func ValidateHandle(handle string) error {
	if len(handle) > 253 {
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
	if finalLabel[0] >= '0' && finalLabel[0] <= '9' {
		return errors.New("the final handle label must start with an ASCII letter")
	}
	return nil
}

// BuildHandleTXTName returns the absolute TXT name and whether it fits in DNS.
func BuildHandleTXTName(handle string) (string, bool) {
	if len(handle) > maxDNSNameLength-len(handleTXTNamePrefix) {
		return "", false
	}
	// The DNS name length limit excludes the trailing root dot.
	return handleTXTNamePrefix + handle + ".", true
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
