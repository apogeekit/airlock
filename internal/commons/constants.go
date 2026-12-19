// Package commons provides shared AT Protocol constants, validation, and
// endpoint helpers.
package commons

// Identifiers used for handle and PDS claims in DID documents.
const (
	ATURIPrefix        = "at://"
	PDSServiceFragment = "atproto_pds"
	PDSServiceType     = "AtprotoPersonalDataServer"
)

const (
	didPrefix           = "did:"
	wellKnownPathPrefix = "/.well-known/"
	didWebDocumentPath  = wellKnownPathPrefix + "did.json"
	plcDirectoryOrigin  = "https://plc.directory"

	HandleDIDPath                   = wellKnownPathPrefix + "atproto-did"
	AuthorizationServerMetadataPath = wellKnownPathPrefix + "oauth-authorization-server"
	ProtectedResourceMetadataPath   = wellKnownPathPrefix + "oauth-protected-resource"
)

const (
	handleTXTNamePrefix = "_atproto."
	maxDNSNameLength    = 253
)

const OAuthSigningAlgorithm = "ES256"
