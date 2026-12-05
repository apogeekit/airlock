package client

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/solimaniac/trmnl-atproto/internal/atproto/model"
	httpclient "github.com/solimaniac/trmnl-atproto/internal/client"
)

type PDSClient struct {
	client *httpclient.Client
}

// NewPDSClient uses the supplied HTTP client to fetch PDS metadata.
func NewPDSClient(client *httpclient.Client) (*PDSClient, error) {
	if client == nil {
		return nil, errors.New("PDS client requires an HTTP client")
	}
	return &PDSClient{client: client}, nil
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
	endpoint := model.BuildEndpointURL(expectedResourceURL, model.ProtectedResourceMetadataPath)

	data, err := fetchOAuthMetadata(ctx, p.client, endpoint)
	if err != nil {
		return nil, fmt.Errorf("fetch protected resource metadata: %w", err)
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
