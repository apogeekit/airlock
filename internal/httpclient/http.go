package httpclient

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	defaultTimeout   = 10 * time.Second
	defaultKeepAlive = 30 * time.Second
)

var (
	ErrRedirect      = errors.New("HTTP redirects are not allowed")
	ErrHTTPSRequired = errors.New("HTTP requests must use HTTPS")
)

// IPResolver is the subset of net.Resolver used for destination validation.
type IPResolver interface {
	LookupNetIP(ctx context.Context, network string, host string) ([]netip.Addr, error)
}

type Client struct {
	transport http.RoundTripper
	resolver  IPResolver
	once      sync.Once
	dial      func(context.Context, string, string) (net.Conn, error)
}

// NewHttpClient disables redirects and requires HTTPS.
// A nil transport uses an independent transport with proxies disabled
// and connections restricted to validated public IPs. A non-nil transport is a
// trusted override and is responsible for its own destination validation.
// A Client must not be copied after first use.
func NewHttpClient(transport http.RoundTripper) *Client {
	c := &Client{transport: transport, resolver: net.DefaultResolver}
	c.initTransport()
	return c
}

// Initialize once so the zero value also enforces destination validation and
// concurrent requests share a connection pool.
func (c *Client) initTransport() {
	c.once.Do(func() {
		if c.transport != nil {
			return
		}
		if c.resolver == nil {
			c.resolver = net.DefaultResolver
		}
		if c.dial == nil {
			dialer := &net.Dialer{Timeout: defaultTimeout, KeepAlive: defaultKeepAlive}
			c.dial = dialer.DialContext
		}
		// Proxies and custom TLS dialers would bypass validated dialing.
		c.transport = &http.Transport{
			DialContext:           c.dialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   defaultTimeout,
			ResponseHeaderTimeout: defaultTimeout,
			ExpectContinueTimeout: time.Second,
		}
	})
}

func (c *Client) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	// Bound DNS and all address attempts together, even for a long transfer.
	ctx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, net.UnknownNetworkError(network)
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("parse destination %q: %w", address, err)
	}
	addrs, err := c.ResolveAllowedIPs(ctx, host)
	if err != nil {
		return nil, err
	}

	var errs []error
	for _, addr := range addrs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ip := addr.Unmap()
		if network == "tcp4" && !ip.Is4() || network == "tcp6" && !ip.Is6() {
			continue
		}
		// Dial the validated IP directly to avoid a second DNS lookup.
		destination := net.JoinHostPort(ip.String(), port)
		conn, err := c.dial(ctx, network, destination)
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(errs) == 0 {
		return nil, fmt.Errorf("no allowed addresses for %q on %s", host, network)
	}
	return nil, fmt.Errorf("dial %q: %w", address, errors.Join(errs...))
}

func (c *Client) Do(req *http.Request) (*http.Response, error) {
	return c.do(req, defaultTimeout)
}

// DoTransfer lets an explicit context deadline cover the whole transfer.
// Without one, keep the usual per-request timeout.
func (c *Client) DoTransfer(req *http.Request) (*http.Response, error) {
	if _, ok := req.Context().Deadline(); ok {
		return c.do(req, 0)
	}
	return c.Do(req)
}

func (c *Client) do(req *http.Request, timeout time.Duration) (*http.Response, error) {
	if err := requireHTTPS(req); err != nil {
		return nil, err
	}
	c.initTransport()
	httpClient := http.Client{
		Transport: c.transport,
		Timeout:   timeout,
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

// ResolveAllowedIPs rejects empty results or any disallowed address.
// Dial the returned IPs directly; resolving again allows DNS rebinding.
func (c *Client) ResolveAllowedIPs(ctx context.Context, hostname string) ([]netip.Addr, error) {
	if c.resolver == nil {
		return nil, errors.New("IP resolver is required")
	}
	addrs, err := c.resolver.LookupNetIP(ctx, "ip", hostname)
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

func requireHTTPS(req *http.Request) error {
	if req != nil && req.URL != nil && req.URL.Scheme != "https" {
		slog.WarnContext(req.Context(), "Rejected non-HTTPS request", "scheme", req.URL.Scheme, "host", req.URL.Hostname())
		return ErrHTTPSRequired
	}
	return nil
}

// Deny entire special-use ranges, even their globally reachable exceptions.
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

// IsAllowedIP accepts public unicast addresses outside special-use ranges.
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
