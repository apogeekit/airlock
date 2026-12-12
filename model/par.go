package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// PARResponse is the result of a pushed authorization request (RFC 9126 §2.2).
type PARResponse struct {
	RequestURI string `json:"request_uri"`
	ExpiresIn  int64  `json:"expires_in"` // Seconds.
}

// ParsePARResponse leaves the request URI opaque and checks that the lifetime
// can be converted to a time.Duration without overflowing.
func ParsePARResponse(data []byte) (*PARResponse, error) {
	fields, err := decodeJSONObject(data)
	if err != nil {
		return nil, fmt.Errorf("PAR response: %w", err)
	}
	var response PARResponse
	if err := json.Unmarshal(fields["request_uri"], &response.RequestURI); err != nil || strings.TrimSpace(response.RequestURI) == "" {
		return nil, errors.New("PAR response: request_uri must be a nonempty string")
	}
	if err := json.Unmarshal(fields["expires_in"], &response.ExpiresIn); err != nil || response.ExpiresIn <= 0 {
		return nil, errors.New("PAR response: expires_in must be a positive integer")
	}
	if response.ExpiresIn > math.MaxInt64/int64(time.Second) {
		return nil, errors.New("PAR response: expires_in overflows time.Duration")
	}
	return &response, nil
}
