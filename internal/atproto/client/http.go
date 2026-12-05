package client

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"

	httpclient "github.com/solimaniac/trmnl-atproto/internal/client"
)

const maxMetadataSize = 1 << 20 // 1 MiB

func fetchOAuthMetadata(ctx context.Context, client *httpclient.Client, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	if client == nil {
		client = httpclient.NewHttpClient(nil)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}

	contentType := resp.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "application/json" {
		return nil, fmt.Errorf("expected Content-Type application/json, got %q", contentType)
	}
	return readLimitedResponseBody(resp.Body, maxMetadataSize)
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
