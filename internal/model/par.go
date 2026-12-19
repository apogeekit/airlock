package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"
)

// PARResponse is a successful pushed authorization response (RFC 9126 §2.2).
type PARResponse struct {
	RequestURI string `json:"request_uri"` // Single-use reference to the pushed authorization request.
	ExpiresIn  int64  `json:"expires_in"`  // Seconds to initiate authorization, independent of the callback deadline.
}

// ValidatePARRequestURI checks the opaque reference without assuming a particular URI scheme.
func ValidatePARRequestURI(requestURI string) error {
	if requestURI == "" {
		return errors.New("request_uri must not be empty")
	}
	for _, r := range requestURI {
		if !isVisibleASCII(r) {
			return errors.New("request_uri must contain only visible ASCII characters")
		}
	}
	return nil
}

// ParsePARResponse validates a pushed authorization response.
func ParsePARResponse(data []byte) (*PARResponse, error) {
	fields, err := decodeJSONObject(data)
	if err != nil {
		return nil, fmt.Errorf("PAR response: %w", err)
	}
	var response PARResponse
	if err := json.Unmarshal(fields["request_uri"], &response.RequestURI); err != nil {
		return nil, errors.New("PAR response: request_uri must be a string")
	}
	if err := ValidatePARRequestURI(response.RequestURI); err != nil {
		return nil, fmt.Errorf("PAR response: %w", err)
	}
	const maxSeconds = math.MaxInt64 / int64(time.Second)
	if err := json.Unmarshal(fields["expires_in"], &response.ExpiresIn); err != nil ||
		response.ExpiresIn <= 0 || response.ExpiresIn > maxSeconds {
		return nil, fmt.Errorf("PAR response: expires_in must be an integer between 1 and %d seconds", maxSeconds)
	}
	return &response, nil
}
