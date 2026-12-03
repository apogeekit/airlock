package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/solimaniac/trmnl-atproto/internal/atproto/model"
	httpclient "github.com/solimaniac/trmnl-atproto/internal/client"
)

// IdentityClient resolves AT Protocol handles over HTTPS.
type IdentityClient struct {
	client *httpclient.Client
}

// NewIdentityClient uses the supplied HTTP client for handle lookups.
func NewIdentityClient(client *httpclient.Client) (*IdentityClient, error) {
	if client == nil {
		return nil, errors.New("identity client requires an HTTP client")
	}
	return &IdentityClient{client: client}, nil
}

// TXTResolver looks up DNS TXT records.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// ResolveHandleDNS returns the unique nonempty did= value from the handle's
// _atproto TXT records.
func ResolveHandleDNS(
	ctx context.Context,
	resolver TXTResolver,
	handle string,
) (string, error) {
	// Use an absolute name to skip the resolver's DNS search suffixes.
	records, err := resolver.LookupTXT(ctx, "_atproto."+handle+".")
	if err != nil {
		return "", fmt.Errorf("resolve handle %q via DNS: look up TXT records: %w", handle, err)
	}

	var did string
	for _, record := range records {
		value, ok := strings.CutPrefix(record, "did=")
		if !ok || value == "" {
			continue
		}
		if did != "" && did != value {
			return "", fmt.Errorf("resolve handle %q via DNS: conflicting DID records", handle)
		}
		did = value
	}
	if did == "" {
		return "", fmt.Errorf("resolve handle %q via DNS: no DID record found", handle)
	}
	return did, nil
}

// ResolveHandleHTTPS resolves a handle using the client's HTTPS transport.
func (c *IdentityClient) ResolveHandleHTTPS(ctx context.Context, handle string) (string, error) {
	return ResolveHandleHTTPS(ctx, c.client, handle)
}

// ResolveHandleHTTPS fetches and validates the DID published at the handle's
// well-known HTTPS endpoint using a caller-provided client.
func ResolveHandleHTTPS(
	ctx context.Context,
	client *httpclient.Client,
	handle string,
) (string, error) {
	if err := model.ValidateHandle(handle); err != nil {
		return "", fmt.Errorf("resolve handle %q via HTTPS: invalid handle: %w", handle, err)
	}
	handle = strings.ToLower(handle)
	tld := handle[strings.LastIndexByte(handle, '.')+1:]
	if !isAllowedHandleTLD(tld) {
		return "", fmt.Errorf("resolve handle %q via HTTPS: reserved TLD %q", handle, tld)
	}
	if client == nil {
		return "", fmt.Errorf("resolve handle %q via HTTPS: HTTP client is required", handle)
	}

	endpoint := "https://" + handle + "/.well-known/atproto-did"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("resolve handle %q via HTTPS: create request: %w", handle, err)
	}
	req.Header.Set("Accept", "text/plain")

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("resolve handle %q via HTTPS: get DID: %w", handle, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("resolve handle %q via HTTPS: unexpected HTTP status %d", handle, resp.StatusCode)
	}

	// Leave room for a maximum-length DID and surrounding whitespace.
	const maxResponseSize = 4 << 10 // 4 KiB
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return "", fmt.Errorf("resolve handle %q via HTTPS: read response: %w", handle, err)
	}
	if len(data) > maxResponseSize {
		return "", fmt.Errorf("resolve handle %q via HTTPS: response body exceeds %d bytes", handle, maxResponseSize)
	}

	did := strings.TrimSpace(string(data))
	if err := model.ValidateDID(did); err != nil {
		return "", fmt.Errorf("resolve handle %q via HTTPS: invalid DID: %w", handle, err)
	}
	return did, nil
}

func isAllowedHandleTLD(tld string) bool {
	switch tld {
	case "alt", "arpa", "example", "internal", "invalid", "local", "localhost", "onion":
		return false
	case "test":
		env := os.Getenv("APP_ENV")
		return env == "development" || env == "test"
	default:
		return true
	}
}
