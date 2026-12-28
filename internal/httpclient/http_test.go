package httpclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

type ipResolverFunc func(context.Context, string, string) ([]netip.Addr, error)

func (f ipResolverFunc) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f(ctx, network, host)
}

func TestResolveAllowedIPs(t *testing.T) {
	lookupErr := errors.New("lookup failed")
	public := netip.MustParseAddr("8.8.8.8")
	for _, tt := range []struct {
		name    string
		addrs   []netip.Addr
		err     error
		wantErr bool
	}{
		{name: "public IPv4 and IPv6", addrs: []netip.Addr{public, netip.MustParseAddr("2606:4700:4700::1111")}},
		{name: "empty", wantErr: true},
		{name: "lookup error", err: lookupErr, wantErr: true},
		{name: "mixed public and private", addrs: []netip.Addr{public, netip.MustParseAddr("10.0.0.1")}, wantErr: true},
		{name: "loopback", addrs: []netip.Addr{netip.MustParseAddr("::1")}, wantErr: true},
		{name: "invalid", addrs: []netip.Addr{{}}, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			resolver := ipResolverFunc(func(gotCtx context.Context, network, host string) ([]netip.Addr, error) {
				if gotCtx != ctx || network != "ip" || host != "example.com" {
					t.Fatal("unexpected lookup arguments")
				}
				return tt.addrs, tt.err
			})
			client := &Client{resolver: resolver}
			got, err := client.ResolveAllowedIPs(ctx, "example.com")
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr = %v", err, tt.wantErr)
			}
			if tt.err != nil && !errors.Is(err, tt.err) {
				t.Fatalf("lookup error not preserved: %v", err)
			}
			if tt.wantErr && got != nil {
				t.Fatalf("returned addresses on failure: %v", got)
			}
			if !tt.wantErr && !reflect.DeepEqual(got, tt.addrs) {
				t.Fatalf("addresses = %v, want %v", got, tt.addrs)
			}
		})
	}
}

func TestNewHttpClientDefaultResolver(t *testing.T) {
	if got := NewHttpClient(nil).resolver; got != net.DefaultResolver {
		t.Fatalf("resolver = %v, want net.DefaultResolver", got)
	}
}

func TestResolveAllowedIPsNilResolver(t *testing.T) {
	client := &Client{}
	if got, err := client.ResolveAllowedIPs(context.Background(), "example.com"); err == nil || got != nil {
		t.Fatalf("got (%v, %v), want nil addresses and an error", got, err)
	}
}

func TestIsAllowedIP(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		want bool
	}{
		{"public IPv4", "8.8.8.8", true},
		{"public IPv4 ending in zero", "8.8.8.0", true},
		{"public IPv4 ending in 255", "8.8.8.255", true},
		{"public IPv6", "2606:4700:4700::1111", true},
		{"public IPv6 Google", "2001:4860:4860::8888", true},
		{"mapped public IPv4", "::ffff:8.8.8.8", true},
		{"unspecified IPv4", "0.0.0.0", false},
		{"this network", "0.1.2.3", false},
		{"loopback IPv4", "127.0.0.1", false},
		{"loopback IPv4 range", "127.255.255.254", false},
		{"private 10", "10.1.2.3", false},
		{"private 172", "172.16.0.1", false},
		{"private 192", "192.168.1.1", false},
		{"link local metadata", "169.254.169.254", false},
		{"CGNAT start", "100.64.0.0", false},
		{"CGNAT end", "100.127.255.255", false},
		{"before CGNAT", "100.63.255.255", true},
		{"after CGNAT", "100.128.0.0", true},
		{"protocol assignments", "192.0.0.8", false},
		{"protocol assignment public exception", "192.0.0.9", false},
		{"documentation 1", "192.0.2.1", false},
		{"6to4 relay", "192.88.99.1", false},
		{"benchmark start", "198.18.0.0", false},
		{"benchmark end", "198.19.255.255", false},
		{"after benchmark", "198.20.0.1", true},
		{"documentation 2", "198.51.100.1", false},
		{"documentation 3", "203.0.113.1", false},
		{"multicast IPv4", "224.0.0.1", false},
		{"multicast IPv4 end", "239.255.255.255", false},
		{"reserved IPv4", "240.0.0.1", false},
		{"reserved IPv4 end", "255.255.255.254", false},
		{"limited broadcast", "255.255.255.255", false},
		{"unspecified IPv6", "::", false},
		{"loopback IPv6", "::1", false},
		{"private IPv6 fc", "fc00::1", false},
		{"private IPv6 fd", "fd12:3456::1", false},
		{"link local IPv6", "fe80::1", false},
		{"deprecated site local", "fec0::1", false},
		{"multicast IPv6", "ff02::1", false},
		{"scoped public IPv6", "2606:4700:4700::1111%eth0", false},
		{"scoped link local", "fe80::1%eth0", false},
		{"scoped mapped public IPv4", "::ffff:8.8.8.8%eth0", false},
		{"IPv4 compatible IPv6", "::127.0.0.1", false},
		{"NAT64 well known", "64:ff9b::7f00:1", false},
		{"NAT64 local", "64:ff9b:1::a00:1", false},
		{"discard only", "100::1", false},
		{"dummy IPv6", "100:0:0:1::1", false},
		{"Teredo", "2001::1", false},
		{"IPv6 benchmarking", "2001:2::1", false},
		{"ORCHID", "2001:10::1", false},
		{"ORCHIDv2", "2001:20::1", false},
		{"IPv6 protocol assignments end", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", false},
		{"after IPv6 protocol assignments", "2001:200::1", true},
		{"IPv6 documentation", "2001:db8::1", false},
		{"6to4 private IPv4", "2002:7f00:1::1", false},
		{"6to4 public IPv4", "2002:808:808::1", false},
		{"IPv6 documentation new", "3fff::1", false},
		{"IPv6 documentation new end", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", false},
		{"after IPv6 documentation", "3fff:1000::1", true},
		{"reserved IPv6", "4000::1", false},
		{"segment routing", "5f00::1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tt.ip)
			if got := IsAllowedIP(addr); got != tt.want {
				t.Errorf("IsAllowedIP(%s) = %v, want %v", addr, got, tt.want)
			}
			// Mapped IPv4 must have exactly the same policy as native IPv4.
			if addr.Is4() {
				mapped := netip.AddrFrom16(addr.As16())
				if got := IsAllowedIP(mapped); got != tt.want {
					t.Errorf("IsAllowedIP(%s) = %v, want %v", mapped, got, tt.want)
				}
			}
		})
	}
	if IsAllowedIP(netip.Addr{}) {
		t.Error("IsAllowedIP accepted an invalid address")
	}
}

func TestNewRejectsRedirects(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/target" {
					t.Error("client followed redirect")
					return
				}
				http.Redirect(w, r, "/target", status)
			}))
			defer server.Close()

			req, err := http.NewRequest(http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			for name, client := range map[string]*Client{
				"transport": NewHttpClient(server.Client().Transport),
			} {
				t.Run(name, func(t *testing.T) {
					_, err := client.Do(req)
					if !errors.Is(err, ErrRedirect) {
						t.Fatalf("expected ErrRedirect, got %v", err)
					}
				})
			}
		})
	}
}

func TestRejectsNonHTTPSRequests(t *testing.T) {
	for _, env := range []string{"", "production", "development", "test"} {
		t.Run(fmt.Sprintf("APP_ENV=%q", env), func(t *testing.T) {
			t.Setenv("APP_ENV", env)
			for _, endpoint := range []string{"http://127.0.0.1", "ftp://example.com", "//example.com/path"} {
				req, err := http.NewRequest(http.MethodGet, endpoint, nil)
				if err != nil {
					t.Fatal(err)
				}
				for name, client := range map[string]*Client{
					"constructor": NewHttpClient(nil),
					"zero value":  {},
				} {
					if _, err := client.Do(req); !errors.Is(err, ErrHTTPSRequired) {
						t.Errorf("%s for %s: got %v, want ErrHTTPSRequired", name, endpoint, err)
					}
				}
			}
		})
	}
}

func TestRejectsNonHTTPSRedirect(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/target", http.StatusFound)
	}))
	defer server.Close()

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewHttpClient(server.Client().Transport).Do(req)
	if !errors.Is(err, ErrHTTPSRequired) {
		t.Fatalf("got %v, want ErrHTTPSRequired", err)
	}
}

func TestNewAllowsSuccess(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := NewHttpClient(server.Client().Transport).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d", resp.StatusCode)
	}
}

type rejectedTransport struct {
	t *testing.T
}

func (r rejectedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	r.t.Error("global default transport handled a request")
	return nil, errors.New("unexpected global transport")
}

func TestDefaultTransportPolicy(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	for name, replacement := range map[string]http.RoundTripper{
		"custom RoundTripper": rejectedTransport{t: t},
		"custom TLS dialer": &http.Transport{
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				t.Error("global default transport dialed TLS")
				return nil, errors.New("unexpected global TLS dialer")
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			http.DefaultTransport = replacement
			for _, c := range []*Client{NewHttpClient(nil), {}} {
				req, err := http.NewRequest(http.MethodGet, "https://127.0.0.1/", nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := c.Do(req); err == nil || !strings.Contains(err.Error(), "disallowed IP address") {
					t.Fatalf("expected IP rejection, got %v", err)
				}
				transport := c.transport.(*http.Transport)
				if transport.TLSHandshakeTimeout != defaultTimeout || transport.ResponseHeaderTimeout != defaultTimeout {
					t.Fatal("missing TLS handshake or response header timeout")
				}
				if transport == replacement || transport.Proxy != nil || transport.DialContext == nil ||
					transport.DialTLS != nil || transport.DialTLSContext != nil {
					t.Fatal("restricted transport inherited global transport settings")
				}
			}
		})
	}
}

func TestRequestsRejectDisallowedDestinations(t *testing.T) {
	for _, zeroValue := range []bool{false, true} {
		for _, addresses := range [][]netip.Addr{
			{netip.MustParseAddr("127.0.0.1")},
			{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.0.0.1")},
		} {
			c := NewHttpClient(nil)
			if zeroValue {
				c = &Client{}
			}
			c.resolver = ipResolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
				return addresses, nil
			})
			c.dial = func(context.Context, string, string) (net.Conn, error) {
				t.Error("dialed before rejecting unsafe destination")
				return nil, errors.New("unexpected dial")
			}
			req, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Do(req); err == nil || !strings.Contains(err.Error(), "disallowed IP address") {
				t.Fatalf("expected IP rejection, got %v", err)
			}
		}
	}
}

func TestRequestDialsValidatedIPAndPreservesHost(t *testing.T) {
	// Even an environment proxy must not intercept resolution or dialing.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" {
			t.Errorf("Host = %q, want example.com", r.Host)
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	c := NewHttpClient(nil)
	defer c.transport.(*http.Transport).CloseIdleConnections()
	lookups := 0
	c.resolver = ipResolverFunc(func(_ context.Context, network, host string) ([]netip.Addr, error) {
		lookups++
		if network != "ip" || host != "example.com" {
			t.Errorf("unexpected lookup: %s %s", network, host)
		}
		if lookups > 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	})
	c.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "8.8.8.8:80" {
			t.Errorf("dial = %s %s, want tcp 8.8.8.8:80", network, address)
		}
		// Only the test dialer redirects the validated connection to loopback.
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	req, err := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	// The internal transport is exercised directly to isolate validated dialing.
	resp, err := c.transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "ok" || lookups != 1 {
		t.Fatalf("body = %q, error = %v, lookups = %d", body, err, lookups)
	}
}

func TestDialContextRejectsNonTCP(t *testing.T) {
	c := &Client{
		resolver: ipResolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
			t.Fatal("unexpected DNS lookup for non-TCP network")
			return nil, nil
		}),
	}
	if _, err := c.dialContext(context.Background(), "udp", "example.com:443"); !errors.Is(err, net.UnknownNetworkError("udp")) {
		t.Fatalf("error = %v, want unknown network udp", err)
	}
}

func TestDialContextFallbackAndFamilies(t *testing.T) {
	v4 := netip.MustParseAddr("8.8.8.8")
	v6 := netip.MustParseAddr("2606:4700:4700::1111")
	for _, tt := range []struct {
		network string
		want    []string
	}{
		{"tcp", []string{"8.8.8.8:443", "[2606:4700:4700::1111]:443"}},
		{"tcp4", []string{"8.8.8.8:443"}},
		{"tcp6", []string{"[2606:4700:4700::1111]:443"}},
	} {
		t.Run(tt.network, func(t *testing.T) {
			c := NewHttpClient(nil)
			c.resolver = ipResolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{v4, v6}, nil
			})
			dialErr := errors.New("connection failed")
			var got []string
			c.dial = func(_ context.Context, network, address string) (net.Conn, error) {
				if network != tt.network {
					t.Errorf("network = %q", network)
				}
				got = append(got, address)
				return nil, dialErr
			}
			if _, err := c.dialContext(context.Background(), tt.network, "example.com:443"); !errors.Is(err, dialErr) {
				t.Fatalf("dial error not preserved: %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("dialed %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDialContextCancellationStopsFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := NewHttpClient(nil)
	var lookupCtx context.Context
	c.resolver = ipResolverFunc(func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		lookupCtx = ctx
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > defaultTimeout {
			t.Error("missing DNS and dial timeout")
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")}, nil
	})
	calls := 0
	c.dial = func(gotCtx context.Context, _, _ string) (net.Conn, error) {
		calls++
		if gotCtx != lookupCtx {
			t.Error("dial did not share the DNS deadline")
		}
		cancel()
		if gotCtx.Err() != context.Canceled {
			t.Error("parent cancellation did not reach the dial")
		}
		return nil, context.Canceled
	}
	if _, err := c.dialContext(ctx, "tcp", "example.com:443"); !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("error = %v, dial calls = %d", err, calls)
	}
}
