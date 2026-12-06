package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/solimaniac/trmnl-atproto/internal/atproto/model"
	httpclient "github.com/solimaniac/trmnl-atproto/internal/client"
)

type txtResolverFunc func(context.Context, string) ([]string, error)

func (f txtResolverFunc) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return f(ctx, name)
}

func TestResolveIdentity(t *testing.T) {
	const (
		handle = "alice.com"
		did    = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
		pds    = "https://pds.alice.com"
	)
	for _, tt := range []struct {
		name      string
		changeDoc func(*model.DIDDocument)
		wantErr   string
	}{
		{name: "confirmed identity"},
		{
			name:      "document ID mismatch",
			changeDoc: func(doc *model.DIDDocument) { doc.ID = "did:web:bob.com" },
			wantErr:   "does not match expected DID",
		},
		{
			name:      "no claimed handle",
			changeDoc: func(doc *model.DIDDocument) { doc.AlsoKnownAs = nil },
			wantErr:   "no valid claimed handle",
		},
		{
			name: "matching later alias does not confirm the handle",
			changeDoc: func(doc *model.DIDDocument) {
				doc.AlsoKnownAs = []string{"at://not-a-handle", "at://bob.com", "at://alice.com"}
			},
			wantErr: "does not match requested handle",
		},
		{
			name:      "invalid PDS endpoint",
			changeDoc: func(doc *model.DIDDocument) { doc.Service[0].ServiceEndpoint = "http://pds.alice.com" },
			wantErr:   "invalid PDS endpoint",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			doc := model.DIDDocument{
				ID:          did,
				AlsoKnownAs: []string{"https://alice.com", "at://not-a-handle", "at://ALICE.com", "at://bob.com"},
				Service: []model.DIDService{{
					ID:              did + "#atproto_pds",
					Type:            "AtprotoPersonalDataServer",
					ServiceEndpoint: pds + "/",
				}},
			}
			if tt.changeDoc != nil {
				tt.changeDoc(&doc)
			}
			data, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			resolver := txtResolverFunc(func(_ context.Context, name string) ([]string, error) {
				if name != "_atproto."+handle+"." {
					t.Errorf("unexpected TXT lookup: %s", name)
				}
				return []string{"did=" + did}, nil
			})
			httpClient := httpclient.NewHttpClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet {
					t.Errorf("got %s %s, want GET", req.Method, req.URL)
				}
				switch req.URL.String() {
				case "https://" + handle + "/.well-known/atproto-did":
					return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
				case "https://plc.directory/" + did:
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"application/did+json"}},
						Body:       io.NopCloser(bytes.NewReader(data)),
					}, nil
				default:
					t.Fatalf("unexpected HTTP request: %s", req.URL)
					return nil, nil
				}
			}))
			client, err := NewATProtoOAuthClient(httpClient, resolver)
			if err != nil {
				t.Fatal(err)
			}
			identity, err := client.ResolveIdentity(t.Context(), "Alice.COM")
			if tt.wantErr != "" {
				if identity != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ResolveIdentity() = (%+v, %v), want nil identity and %q error", identity, err, tt.wantErr)
				}
			} else if err != nil || identity == nil || identity.Handle.String() != handle || identity.DID != did || identity.PDS != pds {
				t.Fatalf("ResolveIdentity() = (%+v, %v), want handle %q, DID %q, PDS %q", identity, err, handle, did, pds)
			}
		})
	}
}

func TestResolveIdentityStopsWhenHandleNotFound(t *testing.T) {
	resolver := txtResolverFunc(func(context.Context, string) ([]string, error) {
		return nil, nil
	})
	httpClient := httpclient.NewHttpClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://alice.com/.well-known/atproto-did" {
			t.Fatalf("unexpected HTTP request: %s", req.URL)
		}
		return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody}, nil
	}))
	client, err := NewATProtoOAuthClient(httpClient, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if identity, err := client.ResolveIdentity(t.Context(), "alice.com"); identity != nil || !errors.Is(err, ErrHandleNotFound) {
		t.Fatalf("ResolveIdentity() = (%+v, %v), want nil identity and handle not found error", identity, err)
	}
}

func TestResolveDIDFetchesDocuments(t *testing.T) {
	const (
		plcDID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
		webDID = "did:web:Alice.example.com"
		webURL = "https://Alice.example.com/.well-known/did.json"
	)
	for _, tt := range []struct {
		did         string
		endpoint    string
		contentType string
	}{
		{plcDID, "https://plc.directory/" + plcDID, "application/json"},
		{webDID, webURL, "application/did+json"},
		{webDID, webURL, "Application/DID+LD+JSON; charset=utf-8"},
		{webDID, webURL, "application/ld+json"},
	} {
		t.Run(tt.contentType, func(t *testing.T) {
			client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.String() != tt.endpoint {
					t.Errorf("got %s %s, want GET %s", req.Method, req.URL, tt.endpoint)
				}
				accept := req.Header.Get("Accept")
				for _, mediaType := range []string{"application/json", "application/did+json", "application/did+ld+json", "application/ld+json"} {
					if !strings.Contains(accept, mediaType) {
						t.Errorf("Accept = %q, missing %s", accept, mediaType)
					}
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {tt.contentType}},
					Body:       io.NopCloser(strings.NewReader(`{"id":"` + tt.did + `"}`)),
				}, nil
			}))
			doc, err := client.ResolveDID(t.Context(), tt.did)
			if err != nil || doc == nil || doc.ID != tt.did {
				t.Fatalf("ResolveDID(%q) = (%+v, %v), want matching document", tt.did, doc, err)
			}
		})
	}
}

func TestResolveDIDRejectsInvalidResponses(t *testing.T) {
	const did = "did:web:alice.example.com"
	const document = `{"id":"` + did + `"}`
	for _, tt := range []struct {
		name        string
		status      int
		contentType string
		body        string
		wantErr     string
	}{
		{"not found", http.StatusNotFound, "application/json", document, "HTTP status 404"},
		{"partial content", http.StatusPartialContent, "application/json", document, "HTTP status 206"},
		{"non-JSON media type", http.StatusOK, "text/plain", document, "Content-Type"},
		{"malformed media type", http.StatusOK, "application/did+json; charset", document, "Content-Type"},
		{"malformed JSON", http.StatusOK, "application/did+json", `{"id":`, "parse DID document"},
		{"missing DID", http.StatusOK, "application/json", `{}`, "invalid DID"},
		{"DID case mismatch", http.StatusOK, "application/json", `{"id":"did:web:Alice.example.com"}`, "does not match"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := newHTTPOnlyTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: tt.status,
					Header:     http.Header{"Content-Type": {tt.contentType}},
					Body:       io.NopCloser(strings.NewReader(tt.body)),
				}, nil
			}))
			doc, err := client.ResolveDID(t.Context(), did)
			if doc != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ResolveDID = (%+v, %v), want nil document and %q error", doc, err, tt.wantErr)
			}
		})
	}
}

func TestResolveDIDLimitsResponseBody(t *testing.T) {
	const did = "did:web:alice.example.com"
	const document = `{"id":"` + did + `"}`
	for _, tt := range []struct {
		name string
		size int
	}{
		{"at limit", maxDIDDocumentSize},
		{"oversized", 2 * maxDIDDocumentSize},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Keep the body valid JSON so only the size limit can reject it.
			body := &trackedMetadataBody{Reader: strings.NewReader(document + strings.Repeat(" ", tt.size-len(document)))}
			client := newHTTPOnlyTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    http.StatusOK,
					Header:        http.Header{"Content-Type": {"application/json"}},
					ContentLength: -1,
					Body:          body,
				}, nil
			}))
			doc, err := client.ResolveDID(t.Context(), did)
			if tt.size <= maxDIDDocumentSize {
				if err != nil || doc == nil {
					t.Fatalf("ResolveDID = (%+v, %v), want valid document", doc, err)
				}
			} else if doc != nil || err == nil || !strings.Contains(err.Error(), "response body exceeds") {
				t.Fatalf("ResolveDID = (%+v, %v), want nil document and size error", doc, err)
			}
			if body.bytesRead > maxDIDDocumentSize+1 || !body.closed {
				t.Errorf("read %d bytes, body closed = %t; want at most %d bytes and a closed body",
					body.bytesRead, body.closed, maxDIDDocumentSize+1)
			}
		})
	}
}

func TestResolveDIDSkipsRequestsOnPreflightErrors(t *testing.T) {
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid DID or canceled context reached HTTPS")
		return nil, nil
	}))
	for _, did := range []string{"not-a-did", "did:key:zExampleKey", "did:plc:alice"} {
		if doc, err := client.ResolveDID(t.Context(), did); doc != nil || err == nil {
			t.Errorf("ResolveDID(%q) = (%+v, %v), want DID validation error", did, doc, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if doc, err := client.ResolveDID(ctx, "did:web:alice.example.com"); doc != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("ResolveDID = (%+v, %v), want cancellation error", doc, err)
	}
}

func TestResolveDIDDoesNotFollowRedirects(t *testing.T) {
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "alice.example.com" {
			t.Fatal("followed redirect to", req.URL)
		}
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": {"https://other.example.com/did.json"}},
		}, nil
	}))
	if doc, err := client.ResolveDID(t.Context(), "did:web:alice.example.com"); doc != nil || !errors.Is(err, httpclient.ErrRedirect) {
		t.Fatalf("ResolveDID = (%+v, %v), want redirect error", doc, err)
	}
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
			oauthClient, err := NewATProtoOAuthClient(client, resolver)
			if err != nil {
				t.Fatal(err)
			}
			did, err := oauthClient.ResolveHandle(t.Context(), "Alice.Example.COM")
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
	oauthClient, err := NewATProtoOAuthClient(client, resolver)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if did, err := oauthClient.ResolveHandle(ctx, "alice.example.com"); did != "" || !errors.Is(err, context.Canceled) {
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
	oauthClient, err := NewATProtoOAuthClient(client, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if did, err := oauthClient.ResolveHandle(ctx, "alice.example.com"); did != "" || !errors.Is(err, context.Canceled) {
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
	oauthClient, err := NewATProtoOAuthClient(client, resolver)
	if err != nil {
		t.Fatal(err)
	}
	for _, handle := range []string{"alice", "alice.example.com.", "\u212A.com", "Alice.LOCAL", "handle.invalid", "Alice.TEST"} {
		if did, err := oauthClient.ResolveHandle(t.Context(), handle); did != "" || err == nil {
			t.Errorf("ResolveHandle(%q) = (%q, %v), want a handle validation error", handle, did, err)
		}
		if did, err := oauthClient.ResolveHandleDNS(t.Context(), handle); did != "" || err == nil {
			t.Errorf("ResolveHandleDNS(%q) = (%q, %v), want a handle validation error", handle, did, err)
		}
		if did, err := oauthClient.ResolveHandleHTTPS(t.Context(), handle); did != "" || err == nil {
			t.Errorf("ResolveHandleHTTPS(%q) = (%q, %v), want a handle validation error", handle, did, err)
		}
		if identity, err := oauthClient.ResolveIdentity(t.Context(), handle); identity != nil || err == nil {
			t.Errorf("ResolveIdentity(%q) = (%+v, %v), want a handle validation error", handle, identity, err)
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
	httpClient := httpclient.NewHttpClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected HTTPS request")
		return nil, nil
	}))
	client, err := NewATProtoOAuthClient(httpClient, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if did, err := client.ResolveHandleDNS(t.Context(), "Alice.Example.COM"); did != want || err != nil {
		t.Errorf("ResolveHandleDNS = (%q, %v), want %q", did, err, want)
	}
}

func TestResolveHandleHTTPSNormalizesHandle(t *testing.T) {
	const want = "did:web:alice.example.com"
	client := newHTTPOnlyTestClient(t, roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.String() != "https://alice.example.com/.well-known/atproto-did" {
			t.Errorf("unexpected HTTPS request: %s %s", req.Method, req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(want))}, nil
	}))
	if did, err := client.ResolveHandleHTTPS(t.Context(), "Alice.Example.COM"); did != want || err != nil {
		t.Errorf("ResolveHandleHTTPS = (%q, %v), want %q", did, err, want)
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
	oauthClient, err := NewATProtoOAuthClient(client, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if did, err := oauthClient.ResolveHandle(t.Context(), handle); did != want || err != nil {
		t.Errorf("ResolveHandle = (%q, %v), want %q", did, err, want)
	}
}
