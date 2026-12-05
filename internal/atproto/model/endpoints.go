package model

import "strings"

const (
	wellKnownPathPrefix = "/.well-known/"

	HandleDIDPath                   = wellKnownPathPrefix + "atproto-did"
	AuthorizationServerMetadataPath = wellKnownPathPrefix + "oauth-authorization-server"
	ProtectedResourceMetadataPath   = wellKnownPathPrefix + "oauth-protected-resource"
)

// BuildEndpointURL joins a validated HTTPS origin with an absolute endpoint path.
func BuildEndpointURL(origin, path string) string {
	return strings.TrimSuffix(origin, "/") + path
}
