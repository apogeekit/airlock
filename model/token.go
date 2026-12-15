package model

import (
	"encoding/json"
	"errors"
	"math"
	"strings"
	"time"

	"github.com/apogeekit/airlock/commons"
)

// TokenResponse is a successful AT Protocol OAuth token response.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type"`
	ExpiresIn    *int64 `json:"expires_in,omitempty"` // Lifetime in seconds, or nil if omitted.
	Scope        string `json:"scope"`                // Granted scopes, which may be fewer than requested.
	Subject      string `json:"sub"`                  // Account DID.
}

// ParseTokenResponse validates a DPoP token response without exposing credentials
// in errors. The caller must bind Subject to the account that started the login.
func ParseTokenResponse(data []byte) (*TokenResponse, error) {
	fields, err := decodeJSONObject(data)
	if err != nil || fields["error"] != nil {
		return nil, errors.New("token response: expected a JSON success object")
	}
	var response TokenResponse
	if !decodeToken(fields["access_token"], &response.AccessToken) {
		return nil, errors.New("token response: invalid access_token")
	}
	if json.Unmarshal(fields["token_type"], &response.TokenType) != nil || !strings.EqualFold(response.TokenType, "DPoP") {
		return nil, errors.New("token response: token_type must be DPoP")
	}
	if raw, ok := fields["refresh_token"]; ok && !decodeToken(raw, &response.RefreshToken) {
		return nil, errors.New("token response: invalid refresh_token")
	}
	if raw, ok := fields["expires_in"]; ok {
		const maxSeconds = math.MaxInt64 / int64(time.Second)
		var seconds int64
		if json.Unmarshal(raw, &seconds) != nil || seconds <= 0 || seconds > maxSeconds {
			return nil, errors.New("token response: invalid expires_in")
		}
		response.ExpiresIn = &seconds
	}
	if json.Unmarshal(fields["scope"], &response.Scope) != nil || validateClientScope(response.Scope) != nil {
		return nil, errors.New("token response: invalid scope or missing atproto")
	}
	if json.Unmarshal(fields["sub"], &response.Subject) != nil || commons.ValidateDID(response.Subject) != nil {
		return nil, errors.New("token response: sub must be a DID")
	}
	return &response, nil
}

func decodeToken(raw json.RawMessage, token *string) bool {
	if json.Unmarshal(raw, token) != nil || *token == "" {
		return false
	}
	for _, r := range *token {
		if !isVisibleASCII(r) {
			return false
		}
	}
	return true
}
