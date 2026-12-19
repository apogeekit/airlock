package client

import (
	"errors"
	"net/http"

	"github.com/apogeekit/airlock/internal/model"
)

// Servers may supply a new nonce even on a successful response (RFC 9449 §8.2).
func extractDPoPNonce(resp *http.Response) (string, error) {
	if resp == nil {
		return "", errors.New("DPoP nonce: missing HTTP response")
	}
	values := resp.Header.Values("DPoP-Nonce")
	if len(values) != 1 {
		return "", errors.New("expected exactly one DPoP-Nonce header")
	}
	if err := model.ValidateDPoPNonce(values[0]); err != nil {
		return "", err
	}
	return values[0], nil
}
