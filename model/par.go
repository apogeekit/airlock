package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// PARResponse contains the request URI and its lifetime in seconds (RFC 9126 §2.2).
type PARResponse struct {
	RequestURI string `json:"request_uri"`
	ExpiresIn  int64  `json:"expires_in"`
}

// ParsePARResponse validates a pushed authorization response.
func ParsePARResponse(data []byte) (*PARResponse, error) {
	fields, err := decodeJSONObject(data)
	if err != nil {
		return nil, fmt.Errorf("PAR response: %w", err)
	}
	var response PARResponse
	if err := json.Unmarshal(fields["request_uri"], &response.RequestURI); err != nil ||
		strings.TrimSpace(response.RequestURI) == "" {
		return nil, errors.New("PAR response: request_uri must be a nonempty string")
	}
	const maxSeconds = math.MaxInt64 / int64(time.Second)
	if err := json.Unmarshal(fields["expires_in"], &response.ExpiresIn); err != nil ||
		response.ExpiresIn <= 0 || response.ExpiresIn > maxSeconds {
		return nil, fmt.Errorf("PAR response: expires_in must be an integer between 1 and %d seconds", maxSeconds)
	}
	return &response, nil
}
