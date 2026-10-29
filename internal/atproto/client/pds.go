package client

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/solimaniac/trmnl-atproto/internal/atproto/model"
)

// Protected resource metadata is a small JSON document. Bound reads even when
// the upstream omits Content-Length or streams a decompressed response.
const maxProtectedResourceMetadataSize = 1 << 20 // 1 MiB

type PDSClient struct {
	client *http.Client
}

// FetchProtectedResourceMetadata fetches and parses the PDS's OAuth metadata.
// pdsURL may be a PDS base URL or the full well-known metadata endpoint.
func (p *PDSClient) FetchProtectedResourceMetadata(
	ctx context.Context,
	pdsURL string,
) (*model.ProtectedResourceMetadata, error) {
	const metadataPath = "/.well-known/oauth-protected-resource"
	endpoint := strings.TrimRight(pdsURL, "/")
	if !strings.HasSuffix(endpoint, metadataPath) {
		endpoint += metadataPath
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	httpClient := p.client
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch protected resource metadata: unexpected HTTP status %s", resp.Status)
	}

	contentType := resp.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "application/json" {
		return nil, fmt.Errorf("fetch protected resource metadata: expected Content-Type application/json, got %q", contentType)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxProtectedResourceMetadataSize+1))
	if err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: read response: %w", err)
	}
	if len(data) > maxProtectedResourceMetadataSize {
		return nil, fmt.Errorf("fetch protected resource metadata: response body exceeds %d bytes", maxProtectedResourceMetadataSize)
	}
	metadata, err := model.ParseProtectedResourceMetadata(data)
	if err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: %w", err)
	}
	expectedResourceURL := strings.TrimSuffix(endpoint, metadataPath)
	if err := metadata.Validate(expectedResourceURL); err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: %w", err)
	}
	return metadata, nil
}
