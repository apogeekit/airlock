package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	httpclient "github.com/solimaniac/trmnl-atproto/internal/client"
)

type txtResolverFunc func(context.Context, string) ([]string, error)

func (f txtResolverFunc) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return f(ctx, name)
}

func TestResolveHandle(t *testing.T) {
	const didA = "did:plc:alice"
	const didB = "did:web:bob.example.com"
	recordsA := []string{"did=" + didA}
	notFound := &net.DNSError{Err: "no such host", IsNotFound: true}
	dnsTimeout := &net.DNSError{Err: "lookup timed out", IsTimeout: true}
	httpsFailure := errors.New("HTTPS transport failed")

	for _, test := range []struct {
		name        string
		records     []string
		dnsErr      error
		status      int
		headers     http.Header
		body        string
		httpsErr    error
		wantDID     string
		wantErr     error
		wantErrText string
	}{
		{name: "matching DIDs", records: recordsA, status: http.StatusOK, body: "\n" + didA + "\n", wantDID: didA},
		{name: "HTTPS not found", records: recordsA, status: http.StatusNotFound, wantDID: didA},
		{name: "HTTPS gone", records: recordsA, status: http.StatusGone, wantDID: didA},
		{name: "HTTPS host has no addresses", records: recordsA, httpsErr: notFound, wantDID: didA},
		{name: "no DNS DID records", records: []string{"v=spf1"}, status: http.StatusOK, body: didB, wantDID: didB},
		{name: "DNS not found", dnsErr: notFound, status: http.StatusOK, body: didB, wantDID: didB},
		{name: "DNS and HTTPS disagree", records: recordsA, status: http.StatusOK, body: didB, wantErr: ErrHandleConflict},
		{name: "conflicting DNS DIDs", records: []string{"did=" + didA, "did=" + didB}, wantErr: ErrHandleConflict},
		{name: "neither source has a DID", status: http.StatusNotFound, wantErr: ErrHandleNotFound},
		{
			name:    "duplicate DID alongside malformed claims",
			records: []string{"did=", "did=did:plc:bad%ZZ", "did=" + didA, "did=" + didA},
			status:  http.StatusNotFound,
			wantDID: didA,
		},
		{name: "malformed DNS claim", records: []string{"did=did:plc:bad%ZZ"}, wantErrText: "invalid DID record"},
		{name: "malformed HTTPS claim beside valid DNS", records: recordsA, status: http.StatusOK, body: "did:web:bad%ZZ", wantErrText: "invalid DID"},
		{name: "DNS timeout", dnsErr: dnsTimeout, wantErr: dnsTimeout},
		{name: "HTTPS transport failure beside valid DNS", records: recordsA, httpsErr: httpsFailure, wantDID: didA},
		{name: "HTTPS transport timeout beside valid DNS", records: recordsA, httpsErr: context.DeadlineExceeded, wantDID: didA},
		{name: "HTTPS transport failure without a DNS DID", httpsErr: httpsFailure, wantErr: httpsFailure},
		{name: "HTTPS canceled beside valid DNS", records: recordsA, httpsErr: context.Canceled, wantErr: context.Canceled},
		{name: "HTTPS 503 beside valid DNS", records: recordsA, status: http.StatusServiceUnavailable, wantErrText: "HTTP status 503"},
		{
			name:    "HTTPS redirect beside valid DNS",
			records: recordsA,
			status:  http.StatusFound,
			headers: http.Header{"Location": {"https://different.example.com/.well-known/atproto-did"}},
			wantErr: httpclient.ErrRedirect,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var dnsCalls, httpsCalls int
			resolver := txtResolverFunc(func(_ context.Context, name string) ([]string, error) {
				dnsCalls++
				if name != "_atproto.alice.example.com." {
					t.Errorf("TXT lookup name = %q", name)
				}
				return test.records, test.dnsErr
			})
			client := httpclient.NewHttpClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
				httpsCalls++
				if dnsCalls != 1 || req.Method != http.MethodGet || req.URL.String() != "https://alice.example.com/.well-known/atproto-did" {
					t.Errorf("got %s %s after %d DNS lookups", req.Method, req.URL, dnsCalls)
				}
				if test.httpsErr != nil {
					return nil, test.httpsErr
				}
				return &http.Response{StatusCode: test.status, Header: test.headers, Body: io.NopCloser(strings.NewReader(test.body))}, nil
			}))
			identity, err := NewIdentityClient(client, resolver)
			if err != nil {
				t.Fatal(err)
			}
			did, err := identity.ResolveHandle(t.Context(), "Alice.Example.COM")
			if did != test.wantDID {
				t.Errorf("ResolveHandle DID = %q, want %q", did, test.wantDID)
			}
			switch {
			case test.wantErr != nil && !errors.Is(err, test.wantErr):
				t.Errorf("ResolveHandle error = %v, want %v", err, test.wantErr)
			case test.wantErrText != "" && (err == nil || !strings.Contains(err.Error(), test.wantErrText)):
				t.Errorf("ResolveHandle error = %v, want %q", err, test.wantErrText)
			case test.wantErr == nil && test.wantErrText == "" && err != nil:
				t.Errorf("unexpected ResolveHandle error: %v", err)
			}
			wantHTTPSCalls := 0
			if test.status != 0 || test.httpsErr != nil {
				wantHTTPSCalls = 1
			}
			if dnsCalls != 1 || httpsCalls != wantHTTPSCalls {
				t.Errorf("got %d DNS and %d HTTPS lookups, want 1 DNS and %d HTTPS", dnsCalls, httpsCalls, wantHTTPSCalls)
			}
		})
	}
}

func TestResolveHandleCancellationStopsHTTPS(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var dnsCalls int
	resolver := txtResolverFunc(func(context.Context, string) ([]string, error) {
		dnsCalls++
		cancel()
		return []string{"did=did:plc:alice"}, nil
	})
	client := httpclient.NewHttpClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("HTTPS request started after cancellation")
		return nil, nil
	}))
	identity, err := NewIdentityClient(client, resolver)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if did, err := identity.ResolveHandle(ctx, "alice.example.com"); did != "" || !errors.Is(err, context.Canceled) {
			t.Errorf("ResolveHandle = (%q, %v), want a cancellation error", did, err)
		}
	}
	if dnsCalls != 1 {
		t.Errorf("DNS lookups = %d, want 1", dnsCalls)
	}
}

func TestResolveHandleCancellationDuringHTTPS(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	resolver := txtResolverFunc(func(context.Context, string) ([]string, error) {
		return []string{"did=did:plc:alice"}, nil
	})
	client := httpclient.NewHttpClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		cancel()
		return nil, errors.New("HTTPS transport interrupted")
	}))
	identity, err := NewIdentityClient(client, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if did, err := identity.ResolveHandle(ctx, "alice.example.com"); did != "" || !errors.Is(err, context.Canceled) {
		t.Errorf("ResolveHandle = (%q, %v), want a cancellation error", did, err)
	}
}

func TestResolveHandleValidatesBeforeLookup(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	resolver := txtResolverFunc(func(context.Context, string) ([]string, error) {
		t.Fatal("invalid or reserved handle reached DNS")
		return nil, nil
	})
	client := httpclient.NewHttpClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid or reserved handle reached HTTPS")
		return nil, nil
	}))
	identity, err := NewIdentityClient(client, resolver)
	if err != nil {
		t.Fatal(err)
	}
	for _, handle := range []string{"alice", "alice.example.com.", "\u212A.com", "Alice.LOCAL", "handle.invalid", "Alice.TEST"} {
		if did, err := identity.ResolveHandle(t.Context(), handle); did != "" || err == nil {
			t.Errorf("ResolveHandle(%q) = (%q, %v), want a handle validation error", handle, did, err)
		}
		if did, err := ResolveHandleDNS(t.Context(), resolver, handle); did != "" || err == nil {
			t.Errorf("ResolveHandleDNS(%q) = (%q, %v), want a handle validation error", handle, did, err)
		}
	}
}

func TestResolveHandleDNSNormalizesHandle(t *testing.T) {
	const want = "did:plc:alice"
	resolver := txtResolverFunc(func(_ context.Context, name string) ([]string, error) {
		if name != "_atproto.alice.example.com." {
			t.Errorf("TXT lookup name = %q", name)
		}
		return []string{"did=" + want}, nil
	})
	if did, err := ResolveHandleDNS(t.Context(), resolver, "Alice.Example.COM"); did != want || err != nil {
		t.Errorf("ResolveHandleDNS = (%q, %v), want %q", did, err, want)
	}
}

func TestResolveHandleUsesHTTPSForLongHandle(t *testing.T) {
	label := strings.Repeat("a", 63)
	handle := strings.Join([]string{label, label, label, strings.Repeat("a", 53)}, ".")
	const want = "did:plc:alice"
	resolver := txtResolverFunc(func(context.Context, string) ([]string, error) {
		t.Fatal("TXT name exceeds the DNS length limit")
		return nil, nil
	})
	client := httpclient.NewHttpClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != handle {
			t.Errorf("HTTPS host = %q, want %q", req.URL.Host, handle)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(want))}, nil
	}))
	identity, err := NewIdentityClient(client, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if did, err := identity.ResolveHandle(t.Context(), handle); did != want || err != nil {
		t.Errorf("ResolveHandle = (%q, %v), want %q", did, err, want)
	}
}
