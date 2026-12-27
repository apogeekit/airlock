package airlock

import "github.com/apogeekit/airlock/internal/model"

var (
	// ErrSignupUnsupported means the provider does not advertise prompt=create.
	ErrSignupUnsupported = model.ErrSignupUnsupported
	// ErrLoginNotFound indicates a missing, expired or already consumed login.
	ErrLoginNotFound = model.ErrLoginNotFound
	// ErrReauthenticationRequired calls for a new authorization flow.
	ErrReauthenticationRequired = model.ErrReauthenticationRequired
	// ErrRefreshUncertain means the refresh token may have been spent. Never retry it.
	ErrRefreshUncertain = model.ErrRefreshUncertain
	// ErrInvalidGrant indicates a definitive rejection by the token endpoint.
	ErrInvalidGrant = model.ErrInvalidGrant
	// ErrSessionExpired indicates an expired token that cannot be refreshed.
	ErrSessionExpired = model.ErrSessionExpired
	// ErrSigningKeyUnavailable indicates the original signing key is unavailable.
	ErrSigningKeyUnavailable = model.ErrSigningKeyUnavailable
	// ErrTokenSubjectMismatch indicates a token for the wrong DID.
	ErrTokenSubjectMismatch = model.ErrTokenSubjectMismatch
)

// AuthorizationError reports a denial from a validated callback.
type AuthorizationError = model.AuthorizationError

// StorageError wraps a persistence failure. The cause may contain sensitive data.
type StorageError = model.StorageError

// TokenEndpointError describes a failed token exchange or refresh.
type TokenEndpointError = model.TokenEndpointError

// XRPCError describes local validation errors and PDS rejections.
// Treat all server-supplied fields as untrusted.
type XRPCError = model.XRPCError
