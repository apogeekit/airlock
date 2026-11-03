package client

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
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
			got, err := ResolveAllowedIPs(ctx, resolver, "example.com")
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

func TestResolveAllowedIPsNilResolver(t *testing.T) {
	if got, err := ResolveAllowedIPs(context.Background(), nil, "example.com"); err == nil || got != nil {
		t.Fatalf("got (%v, %v), want nil addresses and an error", got, err)
	}
}
