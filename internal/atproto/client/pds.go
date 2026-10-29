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

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: read response: %w", err)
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
