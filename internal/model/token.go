package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/apogeekit/airlock/internal/commons"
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
// in errors. The caller must verify Subject against the expected DID or
// independently verify the subject's authorization server for signup.
func ParseTokenResponse(data []byte) (*TokenResponse, error) {
	fields, err := decodeJSONObject(data)
	if err != nil || fields["error"] != nil {
		return nil, errors.New("token response: expected a JSON success object")
	}
	var response TokenResponse
	for _, field := range []struct {
		name string
		dest *string
	}{
		{"access_token", &response.AccessToken},
		{"refresh_token", &response.RefreshToken},
		{"token_type", &response.TokenType},
		{"scope", &response.Scope},
		{"sub", &response.Subject},
	} {
		if raw, ok := fields[field.name]; ok && (json.Unmarshal(raw, field.dest) != nil || *field.dest == "") {
			return nil, fmt.Errorf("token response: invalid %s", field.name)
		}
	}
	if raw, ok := fields["expires_in"]; ok {
		var seconds int64
		if json.Unmarshal(raw, &seconds) != nil {
			return nil, errors.New("token response: invalid expires_in")
		}
		response.ExpiresIn = &seconds
	}
	if err := response.validate(); err != nil {
		return nil, err
	}
	return &response, nil
}

// ValidateSubject requires the exact DID of the account that initiated the login.
func (r *TokenResponse) ValidateSubject(expectedDID string) error {
	if r.Subject == "" || r.Subject != expectedDID {
		return ErrTokenSubjectMismatch
	}
	return nil
}

// NewSession can also receive a TokenResponse constructed without parsing JSON.
func (r *TokenResponse) validate() error {
	const maxSeconds = math.MaxInt64 / int64(time.Second)
	switch {
	case !ValidDPoPAccessToken(r.AccessToken):
		return errors.New("token response: invalid access_token")
	case r.RefreshToken != "" && !validRefreshToken(r.RefreshToken):
		return errors.New("token response: invalid refresh_token")
	case !strings.EqualFold(r.TokenType, "DPoP"):
		return errors.New("token response: token_type must be DPoP")
	case r.ExpiresIn != nil && (*r.ExpiresIn <= 0 || *r.ExpiresIn > maxSeconds):
		return errors.New("token response: invalid expires_in")
	case validateClientScope(r.Scope) != nil:
		return errors.New("token response: invalid scope or missing atproto")
	case commons.ValidateDID(r.Subject) != nil:
		return errors.New("token response: sub must be a DID")
	}
	return nil
}

var token68 = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)

// ValidDPoPAccessToken checks the token68 syntax required by RFC 9449 §7.1.
func ValidDPoPAccessToken(token string) bool {
	return token68.MatchString(token)
}

func validRefreshToken(token string) bool {
	for _, r := range token {
		if !isVisibleASCII(r) {
			return false
		}
	}
	return token != ""
}
