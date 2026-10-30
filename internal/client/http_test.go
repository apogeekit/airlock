package client

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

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
	for _, endpoint := range []string{"http://example.com", "ftp://example.com", "//example.com/path"} {
		for name, client := range map[string]*Client{
			"constructor": NewHttpClient(nil),
			"zero value":  {},
		} {
			t.Run(name+"/"+endpoint, func(t *testing.T) {
				req, err := http.NewRequest(http.MethodGet, endpoint, nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := client.Do(req); !errors.Is(err, ErrHTTPSRequired) {
					t.Fatalf("got %v, want ErrHTTPSRequired", err)
				}
			})
		}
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
