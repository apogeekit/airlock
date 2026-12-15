package client

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/apogeekit/airlock/model"
)

const (
	maxMetadataSize        = 1 << 20 // 1 MiB
	jwtBearerAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// newOAuthFormRequest adds private_key_jwt authentication to one attempt's form.
func newOAuthFormRequest(
	ctx context.Context,
	endpoint string,
	form url.Values,
	transaction *model.AuthorizationTransaction,
	signingKey *ecdsa.PrivateKey,
) (*http.Request, error) {
	assertion, err := transaction.SignClientAssertion(signingKey, time.Now())
	if err != nil {
		return nil, err
	}
	form.Set("client_id", transaction.ClientID)
	form.Set("client_assertion_type", jwtBearerAssertionType)
	form.Set("client_assertion", assertion)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("create OAuth request: %w", err)
	}
	// Don't let the transport replay a signed body. Only the DPoP nonce
	// challenge path may rebuild it with a fresh assertion and proof.
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func (c *atProtoOAuthClient) fetchOAuthMetadata(ctx context.Context, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}
	return readJSONResponseBody(resp, maxMetadataSize)
}

func readJSONResponseBody(resp *http.Response, maxBytes int64) ([]byte, error) {
	contentType := resp.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "application/json" {
		return nil, fmt.Errorf("expected Content-Type application/json, got %q", contentType)
	}
	return readLimitedResponseBody(resp.Body, maxBytes)
}

func readLimitedResponseBody(body io.Reader, maxBytes int64) ([]byte, error) {
	// Read one extra byte to detect oversized bodies without relying on Content-Length.
	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response body exceeds %d bytes", maxBytes)
	}
	return data, nil
}
