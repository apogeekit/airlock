package model

import (
	"errors"
	"fmt"
	"strings"
)

const (
	wellKnownPathPrefix = "/.well-known/"
	didWebDocumentPath  = wellKnownPathPrefix + "did.json"
	plcDirectoryOrigin  = "https://plc.directory"

	HandleDIDPath                   = wellKnownPathPrefix + "atproto-did"
	AuthorizationServerMetadataPath = wellKnownPathPrefix + "oauth-authorization-server"
	ProtectedResourceMetadataPath   = wellKnownPathPrefix + "oauth-protected-resource"
)

// BuildEndpointURL joins a validated HTTPS origin with an absolute endpoint path.
func BuildEndpointURL(origin, path string) string {
	return strings.TrimSuffix(origin, "/") + path
}

func BuildDIDDocumentURL(did string) (string, error) {
	if err := ValidateDID(did); err != nil {
		return "", err
	}
	method, identifier, _ := strings.Cut(strings.TrimPrefix(did, "did:"), ":")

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
		host, err := NewHandle(identifier)
		if err != nil {
			return "", fmt.Errorf("invalid did:web hostname: %w", err)
		}
		if tld := host.TLD(); !IsAllowedHandleTLD(tld) {
			return "", fmt.Errorf("did:web hostname has reserved TLD %q", tld)
		}
		return BuildEndpointURL("https://"+identifier, didWebDocumentPath), nil
	default:
		return "", fmt.Errorf("unsupported DID method %q", method)
	}
}
