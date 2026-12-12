// Package commons provides shared AT Protocol constants, validation, and
// endpoint helpers.
package commons

const (
	// DID document identifiers.
	ATURIPrefix        = "at://"
	PDSServiceFragment = "atproto_pds"
	PDSServiceType     = "AtprotoPersonalDataServer"

	// Discovery endpoints.
	didPrefix           = "did:"
	wellKnownPathPrefix = "/.well-known/"
	didWebDocumentPath  = wellKnownPathPrefix + "did.json"
	plcDirectoryOrigin  = "https://plc.directory"

	HandleDIDPath                   = wellKnownPathPrefix + "atproto-did"
	AuthorizationServerMetadataPath = wellKnownPathPrefix + "oauth-authorization-server"
	ProtectedResourceMetadataPath   = wellKnownPathPrefix + "oauth-protected-resource"

	// DNS configuration.
	handleTXTNamePrefix = "_atproto."
	maxDNSNameLength    = 253

	// OAuth configuration.
	OAuthSigningAlgorithm = "ES256"
	OAuthResponseType     = "code"
	PKCEChallengeMethod   = "S256"
)
