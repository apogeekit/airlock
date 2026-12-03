package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/solimaniac/trmnl-atproto/internal/atproto/model"
	httpclient "github.com/solimaniac/trmnl-atproto/internal/client"
)

// AuthorizationClient fetches AT Protocol OAuth authorization server metadata.
type AuthorizationClient struct {
	client *httpclient.Client
}

// NewAuthorizationClient uses the supplied HTTP client to fetch authorization server metadata.
func NewAuthorizationClient(client *httpclient.Client) (*AuthorizationClient, error) {
	if client == nil {
		return nil, errors.New("authorization client requires an HTTP client")
	}
	return &AuthorizationClient{client: client}, nil
}

// FetchAuthorizationServerMetadata accepts an issuer origin with an optional
// root slash and requires the returned issuer to match the origin exactly.
func (a *AuthorizationClient) FetchAuthorizationServerMetadata(
	ctx context.Context,
	issuer string,
) (*model.AuthorizationServerMetadata, error) {
	issuer = strings.TrimSuffix(issuer, "/")
	if err := model.ValidateAuthorizationServerOrigin(issuer); err != nil {
		return nil, fmt.Errorf("fetch authorization server metadata: invalid issuer: %w", err)
	}

	data, err := fetchOAuthMetadata(ctx, a.client, issuer+"/.well-known/oauth-authorization-server")
	if err != nil {
		return nil, fmt.Errorf("fetch authorization server metadata: %w", err)
	}
	metadata, err := model.ParseAuthorizationServerMetadata(data)
	if err != nil {
		return nil, fmt.Errorf("fetch authorization server metadata: %w", err)
	}
	if metadata.Issuer != issuer {
		return nil, fmt.Errorf("fetch authorization server metadata: issuer %q does not match expected issuer %q", metadata.Issuer, issuer)
	}
	return metadata, nil
}

// Bound metadata reads even when the upstream omits Content-Length or streams
// a decompressed response.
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

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataSize+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(data) > maxMetadataSize {
		return nil, fmt.Errorf("response body exceeds %d bytes", maxMetadataSize)
	}
	return data, nil
}
