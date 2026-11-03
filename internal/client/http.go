package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"time"
)

const defaultTimeout = 10 * time.Second

var (
	ErrRedirect      = errors.New("HTTP redirects are not allowed")
	ErrHTTPSRequired = errors.New("HTTP requests must use HTTPS")
)

// IPResolver resolves hostnames to IP addresses.
// It is implemented by *net.Resolver.
type IPResolver interface {
	LookupNetIP(ctx context.Context, network string, host string) ([]netip.Addr, error)
}

// ResolveAllowedIPs resolves hostname and rejects the entire result if any
// address is not a public, non-special-use destination. Callers must dial the
// returned addresses directly rather than resolve hostname again.
func ResolveAllowedIPs(ctx context.Context, resolver IPResolver, hostname string) ([]netip.Addr, error) {
	if resolver == nil {
		return nil, errors.New("IP resolver is required")
	}
	addrs, err := resolver.LookupNetIP(ctx, "ip", hostname)
	if err != nil {
		return nil, fmt.Errorf("resolve %q: %w", hostname, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("resolve %q: no IP addresses found", hostname)
	}
	for _, addr := range addrs {
		if !IsAllowedIP(addr) {
			return nil, fmt.Errorf("resolve %q: disallowed IP address %s", hostname, addr)
		}
	}
	return addrs, nil
}

type Client struct {
	transport http.RoundTripper
}

// NewHttpClient creates an HTTPS-only client with a default timeout and no redirects.
// A nil transport uses http.DefaultTransport.
func NewHttpClient(transport http.RoundTripper) *Client {
	return &Client{transport: transport}
}

// requireHTTPS also applies to initial requests, which CheckRedirect never sees.
func requireHTTPS(req *http.Request) error {
	if req != nil && req.URL != nil && req.URL.Scheme != "https" {
		slog.WarnContext(req.Context(), "Rejected non-HTTPS request", "scheme", req.URL.Scheme, "host", req.URL.Hostname())
		return ErrHTTPSRequired
	}
	return nil
}

func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if err := requireHTTPS(req); err != nil {
		return nil, err
	}
	httpClient := http.Client{
		Transport: c.transport,
		Timeout:   defaultTimeout,
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if err := requireHTTPS(req); err != nil {
				return err
			}
			slog.WarnContext(req.Context(), "Rejected HTTP redirect", "host", req.URL.Hostname())
			return ErrRedirect
		},
	}
	return httpClient.Do(req)
}

// Block IANA special-use ranges, including globally reachable exceptions.
var blockedIPPrefixes = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // This network.
	netip.MustParsePrefix("100.64.0.0/10"),   // Shared address space (CGNAT).
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments.
	netip.MustParsePrefix("192.0.2.0/24"),    // Documentation.
	netip.MustParsePrefix("192.88.99.0/24"),  // Deprecated 6to4 relay anycast.
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking.
	netip.MustParsePrefix("198.51.100.0/24"), // Documentation.
	netip.MustParsePrefix("203.0.113.0/24"),  // Documentation.
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved, including limited broadcast.
	netip.MustParsePrefix("2001::/23"),       // IETF protocol assignments, including Teredo.
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation.
	netip.MustParsePrefix("2002::/16"),       // 6to4 (can embed non-public IPv4).
	netip.MustParsePrefix("3fff::/20"),       // Documentation.
}

var publicIPv6Prefix = netip.MustParsePrefix("2000::/3")

// IsAllowedIP reports whether addr is a public, non-special-use destination.
// Apply to the actual dial destination to prevent DNS rebinding.
func IsAllowedIP(addr netip.Addr) bool {
	// Check zones before Unmap discards them.
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	if addr.Is6() && !publicIPv6Prefix.Contains(addr) {
		return false
	}
	for _, prefix := range blockedIPPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
