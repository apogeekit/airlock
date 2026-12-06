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

	"github.com/solimaniac/trmnl-atproto/internal/atproto/commons"
	"github.com/solimaniac/trmnl-atproto/internal/atproto/model"
)

const maxDIDDocumentSize = 1 << 20 // 1 MiB

var (
	ErrHandleNotFound = errors.New("no DID record found")
	// ErrHandleConflict indicates that resolution found different valid DIDs.
	ErrHandleConflict = errors.New("conflicting DID records")

	errHTTPSTransport = errors.New("HTTPS transport failed")
)

// TXTResolver looks up DNS TXT records.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

func (c *atProtoOAuthClient) ResolveIdentity(ctx context.Context, handle string) (*model.Identity, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	normalized, err := parseHandleForResolution(handle)
	if err != nil {
		return nil, fmt.Errorf("resolve identity %q: %w", handle, err)
	}
	did, err := c.resolveHandle(ctx, normalized)
	if err != nil {
		return nil, fmt.Errorf("resolve identity %q: %w", normalized, err)
	}
	doc, err := c.ResolveDID(ctx, did)
	if err != nil {
		return nil, fmt.Errorf("resolve identity %q: %w", normalized, err)
	}
	claimed, err := doc.ClaimedHandle()
	if err != nil {
		return nil, fmt.Errorf("resolve identity %q: DID %q: %w", normalized, did, err)
	}
	if claimed != normalized {
		return nil, fmt.Errorf("resolve identity: DID %q claims handle %q, which does not match requested handle %q", did, claimed, normalized)
	}
	pds, err := doc.PDSEndpoint()
	if err != nil {
		return nil, fmt.Errorf("resolve identity %q: DID %q: %w", normalized, did, err)
	}
	return &model.Identity{Handle: normalized, DID: did, PDS: pds}, nil
}

func (c *atProtoOAuthClient) ResolveDID(ctx context.Context, did string) (*model.DIDDocument, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	endpoint, err := commons.BuildDIDDocumentURL(did)
	if err != nil {
		return nil, fmt.Errorf("resolve DID %q: %w", did, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("resolve DID %q: create request: %w", did, err)
	}
	req.Header.Set("Accept", "application/did+ld+json, application/did+json, application/ld+json, application/json")

	resp, err := c.httpClient.Do(req)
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

func (c *atProtoOAuthClient) ResolveHandle(ctx context.Context, handle string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	normalized, err := parseHandleForResolution(handle)
	if err != nil {
		return "", fmt.Errorf("resolve handle %q: %w", handle, err)
	}
	return c.resolveHandle(ctx, normalized)
}

func (c *atProtoOAuthClient) resolveHandle(ctx context.Context, handle model.Handle) (string, error) {
	dnsDID, dnsErr := c.lookupHandleDNS(ctx, handle)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if dnsErr != nil && !errors.Is(dnsErr, ErrHandleNotFound) {
		return "", dnsErr
	}

	httpsDID, httpsErr := c.lookupHandleHTTPS(ctx, handle)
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
		return "", fmt.Errorf("resolve handle %q: %w: DNS returned %q, HTTPS returned %q", handle, ErrHandleConflict, dnsDID, httpsDID)
	case dnsDID != "":
		return dnsDID, nil
	case httpsDID != "":
		return httpsDID, nil
	default:
		return "", fmt.Errorf("resolve handle %q via DNS and HTTPS: %w", handle, ErrHandleNotFound)
	}
}

func (c *atProtoOAuthClient) ResolveHandleDNS(ctx context.Context, handle string) (string, error) {
	normalized, err := parseHandleForResolution(handle)
	if err != nil {
		return "", fmt.Errorf("resolve handle %q via DNS: %w", handle, err)
	}
	return c.lookupHandleDNS(ctx, normalized)
}

func (c *atProtoOAuthClient) lookupHandleDNS(ctx context.Context, handle model.Handle) (string, error) {
	name, ok := commons.BuildHandleTXTName(handle.String())
	if !ok {
		return "", fmt.Errorf("resolve handle %q via DNS: TXT name exceeds DNS length limit: %w", handle, ErrHandleNotFound)
	}
	records, err := c.resolver.LookupTXT(ctx, name)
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

func (c *atProtoOAuthClient) ResolveHandleHTTPS(ctx context.Context, handle string) (string, error) {
	normalized, err := parseHandleForResolution(handle)
	if err != nil {
		return "", fmt.Errorf("resolve handle %q via HTTPS: %w", handle, err)
	}
	return c.lookupHandleHTTPS(ctx, normalized)
}

func (c *atProtoOAuthClient) lookupHandleHTTPS(ctx context.Context, handle model.Handle) (string, error) {
	endpoint := commons.BuildEndpointURL("https://"+handle.String(), commons.HandleDIDPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("resolve handle %q via HTTPS: create request: %w", handle, err)
	}
	req.Header.Set("Accept", "text/plain")

	resp, err := c.httpClient.Do(req)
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
	if err := commons.ValidateDID(did); err != nil {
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
	if tld := handle.TLD(); !commons.IsAllowedHandleTLD(tld) {
		return model.Handle{}, fmt.Errorf("reserved TLD %q", tld)
	}
	return handle, nil
}
