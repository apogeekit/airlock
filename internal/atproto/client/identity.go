package client

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/solimaniac/trmnl-atproto/internal/atproto/model"
	httpclient "github.com/solimaniac/trmnl-atproto/internal/client"
)

const maxDIDDocumentSize = 1 << 20 // 1 MiB

var (
	ErrHandleNotFound = errors.New("no DID record found")
	// ErrHandleConflict indicates that resolution found different valid DIDs.
	ErrHandleConflict = errors.New("conflicting DID records")

	errHTTPSTransport = errors.New("HTTPS transport failed")
)

// IdentityClient resolves AT Protocol handles and DID documents.
type IdentityClient struct {
	client   *httpclient.Client
	resolver TXTResolver
}

func NewIdentityClient(client *httpclient.Client, resolver TXTResolver) (*IdentityClient, error) {
	if client == nil {
		return nil, errors.New("identity client requires an HTTP client")
	}
	if resolver == nil {
		return nil, errors.New("identity client requires a TXT resolver")
	}
	return &IdentityClient{client: client, resolver: resolver}, nil
}

type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// ResolveDID fetches a DID document over HTTPS and requires its ID to match did exactly.
func (c *IdentityClient) ResolveDID(ctx context.Context, did string) (*model.DIDDocument, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	endpoint, err := model.BuildDIDDocumentURL(did)
	if err != nil {
		return nil, fmt.Errorf("resolve DID %q: %w", did, err)
	}
	if c.client == nil {
		return nil, fmt.Errorf("resolve DID %q: HTTP client is required", did)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("resolve DID %q: create request: %w", did, err)
	}
	req.Header.Set("Accept", "application/did+ld+json, application/did+json, application/ld+json, application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("resolve DID %q: %w", did, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("resolve DID %q: unexpected HTTP status %d", did, resp.StatusCode)
	}

	contentType := resp.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(contentType)
	isJSON := mediaType == "application/json" ||
		(strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json"))
	if err != nil || !isJSON {
		return nil, fmt.Errorf("resolve DID %q: expected a JSON Content-Type, got %q", did, contentType)
	}

	data, err := readLimitedResponseBody(resp.Body, maxDIDDocumentSize)
	if err != nil {
		return nil, fmt.Errorf("resolve DID %q: %w", did, err)
	}
	doc, err := model.ParseDIDDocument(data)
	if err != nil {
		return nil, fmt.Errorf("resolve DID %q: %w", did, err)
	}
	if err := doc.Validate(did); err != nil {
		return nil, fmt.Errorf("resolve DID %q: %w", did, err)
	}
	return doc, nil
}

// ResolveHandle queries DNS first, then checks the handle's HTTPS endpoint.
// A valid DNS DID is sufficient if the HTTPS transport fails.
func (c *IdentityClient) ResolveHandle(ctx context.Context, handle string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	normalized, err := parseHandleForResolution(handle)
	if err != nil {
		return "", fmt.Errorf("resolve handle %q: %w", handle, err)
	}

	dnsDID, dnsErr := resolveHandleDNS(ctx, c.resolver, normalized)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if dnsErr != nil && !errors.Is(dnsErr, ErrHandleNotFound) {
		return "", dnsErr
	}

	httpsDID, httpsErr := resolveHandleHTTPS(ctx, c.client, normalized)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if httpsErr != nil && !errors.Is(httpsErr, ErrHandleNotFound) {
		if dnsDID != "" && errors.Is(httpsErr, errHTTPSTransport) {
			return dnsDID, nil
		}
		return "", httpsErr
	}

	switch {
	case dnsDID != "" && httpsDID != "" && dnsDID != httpsDID:
		return "", fmt.Errorf("resolve handle %q: %w: DNS returned %q, HTTPS returned %q", normalized, ErrHandleConflict, dnsDID, httpsDID)
	case dnsDID != "":
		return dnsDID, nil
	case httpsDID != "":
		return httpsDID, nil
	default:
		return "", fmt.Errorf("resolve handle %q via DNS and HTTPS: %w", normalized, ErrHandleNotFound)
	}
}

// ResolveHandleDNS returns the unique valid DID from the handle's _atproto TXT records.
func ResolveHandleDNS(
	ctx context.Context,
	resolver TXTResolver,
	handle string,
) (string, error) {
	normalized, err := parseHandleForResolution(handle)
	if err != nil {
		return "", fmt.Errorf("resolve handle %q via DNS: %w", handle, err)
	}
	return resolveHandleDNS(ctx, resolver, normalized)
}

func resolveHandleDNS(ctx context.Context, resolver TXTResolver, handle model.Handle) (string, error) {
	if resolver == nil {
		return "", fmt.Errorf("resolve handle %q via DNS: TXT resolver is required", handle)
	}
	name, ok := model.BuildHandleTXTName(handle.String())
	if !ok {
		return "", fmt.Errorf("resolve handle %q via DNS: TXT name exceeds DNS length limit: %w", handle, ErrHandleNotFound)
	}
	records, err := resolver.LookupTXT(ctx, name)
	if err != nil {
		if isDNSNotFound(err) {
			return "", fmt.Errorf("resolve handle %q via DNS: %w: %w", handle, ErrHandleNotFound, err)
		}
		return "", fmt.Errorf("resolve handle %q via DNS: look up TXT records: %w", handle, err)
	}

	var did string
	var invalidDIDErr error
	for _, record := range records {
		value, ok := strings.CutPrefix(record, "did=")
		if !ok {
			continue
		}
		if err := validateResolvedDID(value); err != nil {
			invalidDIDErr = err
			continue
		}
		if did != "" && did != value {
			return "", fmt.Errorf("resolve handle %q via DNS: %w", handle, ErrHandleConflict)
		}
		did = value
	}
	if did != "" {
		return did, nil
	}
	if invalidDIDErr != nil {
		return "", fmt.Errorf("resolve handle %q via DNS: invalid DID record: %w", handle, invalidDIDErr)
	}
	return "", fmt.Errorf("resolve handle %q via DNS: %w", handle, ErrHandleNotFound)
}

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
	normalized, err := parseHandleForResolution(handle)
	if err != nil {
		return "", fmt.Errorf("resolve handle %q via HTTPS: %w", handle, err)
	}
	return resolveHandleHTTPS(ctx, client, normalized)
}

func resolveHandleHTTPS(ctx context.Context, client *httpclient.Client, handle model.Handle) (string, error) {
	if client == nil {
		return "", fmt.Errorf("resolve handle %q via HTTPS: HTTP client is required", handle)
	}

	endpoint := model.BuildEndpointURL("https://"+handle.String(), model.HandleDIDPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("resolve handle %q via HTTPS: create request: %w", handle, err)
	}
	req.Header.Set("Accept", "text/plain")

	resp, err := client.Do(req)
	if err != nil {
		if isDNSNotFound(err) {
			return "", fmt.Errorf("resolve handle %q via HTTPS: %w: %w", handle, ErrHandleNotFound, err)
		}
		if resp == nil && !errors.Is(err, context.Canceled) {
			return "", fmt.Errorf("resolve handle %q via HTTPS: %w: %w", handle, errHTTPSTransport, err)
		}
		return "", fmt.Errorf("resolve handle %q via HTTPS: get DID: %w", handle, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return "", fmt.Errorf("resolve handle %q via HTTPS: HTTP status %d: %w", handle, resp.StatusCode, ErrHandleNotFound)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("resolve handle %q via HTTPS: unexpected HTTP status %d", handle, resp.StatusCode)
	}

	// Leave room for a maximum-length DID and surrounding whitespace.
	const maxResponseSize = 4 << 10
	data, err := readLimitedResponseBody(resp.Body, maxResponseSize)
	if err != nil {
		return "", fmt.Errorf("resolve handle %q via HTTPS: %w", handle, err)
	}

	did := strings.TrimSpace(string(data))
	if err := validateResolvedDID(did); err != nil {
		return "", fmt.Errorf("resolve handle %q via HTTPS: invalid DID: %w", handle, err)
	}
	return did, nil
}

func isDNSNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func validateResolvedDID(did string) error {
	if err := model.ValidateDID(did); err != nil {
		return err
	}
	// Check percent escapes while retaining the original DID for comparison.
	_, err := url.PathUnescape(did)
	return err
}

func parseHandleForResolution(raw string) (model.Handle, error) {
	handle, err := model.NewHandle(raw)
	if err != nil {
		return model.Handle{}, fmt.Errorf("invalid handle: %w", err)
	}
	if tld := handle.TLD(); !model.IsAllowedHandleTLD(tld) {
		return model.Handle{}, fmt.Errorf("reserved TLD %q", tld)
	}
	return handle, nil
}
