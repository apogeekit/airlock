package commons

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// BuildEndpointURL joins a validated HTTPS origin with an absolute endpoint path.
func BuildEndpointURL(origin, path string) string {
	return strings.TrimSuffix(origin, "/") + path
}

// ParsePDSOrigin accepts an HTTPS origin with an optional root slash and
// returns it without a path. Endpoint URLs are deliberately not accepted.
func ParsePDSOrigin(raw string) (*url.URL, error) {
	origin, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if origin.Scheme != "https" || origin.Hostname() == "" || origin.Opaque != "" {
		return nil, errors.New("must be an absolute HTTPS URL with a hostname")
	}
	if origin.User != nil ||
		(origin.Path != "" && origin.Path != "/") ||
		origin.RawPath != "" ||
		origin.RawQuery != "" || origin.ForceQuery ||
		strings.Contains(raw, "#") {
		return nil, errors.New("must not contain credentials, a non-root path, a query, or a fragment")
	}
	origin.Path = ""
	return origin, nil
}

// BuildDIDDocumentURL returns the resolution URL for a supported AT Protocol DID.
func BuildDIDDocumentURL(did string) (string, error) {
	return BuildDIDDocumentURLWithPolicy(did, false)
}

// BuildDIDDocumentURLWithPolicy optionally admits did:web hosts under .test.
func BuildDIDDocumentURLWithPolicy(did string, allowTestHandles bool) (string, error) {
	if err := ValidateDID(did); err != nil {
		return "", err
	}
	method, identifier, _ := strings.Cut(strings.TrimPrefix(did, didPrefix), ":")

	switch method {
	case "plc":
		if len(identifier) != 24 {
			return "", errors.New("did:plc identifier must contain exactly 24 characters")
		}
		for _, char := range identifier {
			if (char < 'a' || char > 'z') && (char < '2' || char > '7') {
				return "", errors.New("did:plc identifier must contain only lowercase Base32 characters")
			}
		}
		return BuildEndpointURL(plcDirectoryOrigin, "/"+did), nil
	case "web":
		if err := ValidateHandle(identifier); err != nil {
			return "", fmt.Errorf("invalid did:web hostname: %w", err)
		}
		if tld := HandleTLD(identifier); !IsAllowedHandleTLDWithPolicy(tld, allowTestHandles) {
			return "", fmt.Errorf("did:web hostname has reserved TLD %q", tld)
		}
		return BuildEndpointURL("https://"+identifier, didWebDocumentPath), nil
	default:
		return "", fmt.Errorf("unsupported DID method %q", method)
	}
}

// BuildHandleTXTName returns the absolute TXT name and whether it fits in DNS.
func BuildHandleTXTName(handle string) (string, bool) {
	if len(handle) > maxDNSNameLength-len(handleTXTNamePrefix) {
		return "", false
	}
	// The DNS name length limit excludes the trailing root dot.
	return handleTXTNamePrefix + handle + ".", true
}
