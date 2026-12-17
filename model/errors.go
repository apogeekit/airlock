package model

import (
	"errors"
	"fmt"
	"net/http"
)

var (
	ErrLoginNotFound            = errors.New("pending login not found or expired")
	ErrSessionExpired           = errors.New("session access token expired")
	ErrReauthenticationRequired = errors.New("reauthentication required")
	ErrRefreshUncertain         = errors.New("refresh outcome uncertain")
	ErrInvalidGrant             = errors.New("invalid_grant")
	ErrSigningKeyUnavailable    = errors.New("original client signing key unavailable")
	ErrTokenSubjectMismatch     = errors.New("token subject does not match the requested account")
)

// TokenEndpointError omits the server's description and URI. Code is untrusted.
type TokenEndpointError struct {
	StatusCode int
	Code       string
}

func (e *TokenEndpointError) Error() string {
	msg := fmt.Sprintf("token endpoint: unexpected HTTP status %d", e.StatusCode)
	switch e.Code {
	case "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
		"unsupported_grant_type", "invalid_scope", "invalid_dpop_proof", "use_dpop_nonce",
		"server_error", "temporarily_unavailable":
		return msg + ": " + e.Code
	}
	return msg
}

func (e *TokenEndpointError) Is(target error) bool {
	return target == ErrInvalidGrant && e.StatusCode == http.StatusBadRequest && e.Code == "invalid_grant"
}

// AuthorizationError reports an OAuth error from a validated callback.
// Code is untrusted; Error does not echo arbitrary callback values.
type AuthorizationError struct{ Code string }

func (e *AuthorizationError) Error() string {
	if e.Code == "access_denied" {
		return "OAuth authorization failed: access_denied"
	}
	return "OAuth authorization failed"
}

// StorageError identifies OAuth persistence failures.
type StorageError struct{ Cause error }

func (e *StorageError) Error() string { return "OAuth storage failure" }
func (e *StorageError) Unwrap() error { return e.Cause }
