package client

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/solimaniac/trmnl-atproto/internal/atproto/model"
	httpclient "github.com/solimaniac/trmnl-atproto/internal/client"
)

// Protected resource metadata is a small JSON document. Bound reads even when
// the upstream omits Content-Length or streams a decompressed response.
const maxProtectedResourceMetadataSize = 1 << 20 // 1 MiB

type PDSClient struct {
	client *httpclient.Client
}

func (p *PDSClient) FetchProtectedResourceMetadata(
	ctx context.Context,
	pdsURL string,
) (*model.ProtectedResourceMetadata, error) {
	origin, err := parsePDSOrigin(pdsURL)
	if err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: invalid PDS origin: %w", err)
	}
	expectedResourceURL := origin.String()
	endpoint := *origin
	endpoint.Path = "/.well-known/oauth-protected-resource"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	httpClient := p.client
	if httpClient == nil {
		httpClient = httpclient.NewHttpClient(nil)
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
	if err := metadata.Validate(expectedResourceURL); err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: %w", err)
	}
	return metadata, nil
}

// parsePDSOrigin accepts an HTTPS origin with an optional root slash and
// returns it without a path. Endpoint URLs are deliberately not accepted.
func parsePDSOrigin(raw string) (*url.URL, error) {
	origin, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if origin.Scheme != "https" || origin.Hostname() == "" || origin.Opaque != "" {
		return nil, fmt.Errorf("must be an absolute HTTPS URL with a hostname")
	}
	if origin.User != nil ||
		(origin.Path != "" && origin.Path != "/") ||
		origin.RawPath != "" ||
		origin.RawQuery != "" || origin.ForceQuery ||
		strings.Contains(raw, "#") {
		return nil, fmt.Errorf("must not contain credentials, a non-root path, a query, or a fragment")
	}
	origin.Path = ""
	return origin, nil
}
