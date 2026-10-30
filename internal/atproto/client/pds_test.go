package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	httpclient "github.com/solimaniac/trmnl-atproto/internal/client"
)

func TestFetchProtectedResourceMetadata(t *testing.T) {
	for _, suffix := range []string{"", "/"} {
		t.Run(suffix, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/.well-known/oauth-protected-resource" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				if got := r.Header.Get("Accept"); got != "application/json" {
					t.Errorf("Accept = %q, want application/json", got)
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"resource":"https://%s","authorization_servers":["https://auth.example"]}`, r.Host)
			}))
			defer server.Close()

			client := &PDSClient{client: httpclient.NewHttpClient(server.Client().Transport)}
			metadata, err := client.FetchProtectedResourceMetadata(context.Background(), server.URL+suffix)
			if err != nil {
				t.Fatal(err)
			}
			if metadata.Resource != server.URL || len(metadata.AuthorizationServers) != 1 || metadata.AuthorizationServers[0] != "https://auth.example" {
				t.Fatalf("unexpected metadata: %+v", metadata)
			}
		})
	}
}

func TestFetchProtectedResourceMetadataResourceMismatch(t *testing.T) {
	for _, suffix := range []string{"", "/"} {
		t.Run(suffix, func(t *testing.T) {
			client := &PDSClient{client: httpclient.NewHttpClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"resource":"https://other.example","authorization_servers":["https://auth.example"]}`)),
				}, nil
			}))}
			metadata, err := client.FetchProtectedResourceMetadata(context.Background(), "https://pds.example"+suffix)
			if err == nil || metadata != nil {
				t.Fatalf("got (%+v, %v), want nil metadata and a resource mismatch error", metadata, err)
			}
			if !strings.Contains(err.Error(), "does not match expected resource URL") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestFetchProtectedResourceMetadataInvalidOrigin(t *testing.T) {
	for _, raw := range []string{
		"",
		"://invalid",
		"pds.example",
		"//pds.example",
		"http://pds.example",
		"https:///",
		"https:pds.example",
		"https://user:pass@pds.example",
		"https://pds.example/path",
		"https://pds.example//",
		"https://pds.example/%2F",
		"https://pds.example/.well-known/oauth-protected-resource",
		"https://pds.example?foo=bar",
		"https://pds.example?",
		"https://pds.example#section",
		"https://pds.example#",
	} {
		t.Run(raw, func(t *testing.T) {
			client := &PDSClient{client: httpclient.NewHttpClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
				t.Error("invalid origin must not cause an HTTP request")
				return nil, errors.New("unexpected HTTP request")
			}))}
			metadata, err := client.FetchProtectedResourceMetadata(context.Background(), raw)
			if err == nil || metadata != nil || !strings.Contains(err.Error(), "invalid PDS origin") {
				t.Fatalf("got (%+v, %v), want nil metadata and invalid PDS origin error", metadata, err)
			}
		})
	}
}

func TestFetchProtectedResourceMetadataResponseErrors(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		body   string
	}{
		{"not found", http.StatusNotFound, `{}`},
		{"server error", http.StatusInternalServerError, `{}`},
		{"invalid JSON", http.StatusOK, `not json`},
		{"invalid metadata", http.StatusOK, `{"resource":"https://pds.example","authorization_servers":[]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				io.WriteString(w, tt.body)
			}))
			defer server.Close()

			client := &PDSClient{client: httpclient.NewHttpClient(server.Client().Transport)}
			metadata, err := client.FetchProtectedResourceMetadata(context.Background(), server.URL)
			if err == nil || metadata != nil {
				t.Fatalf("got (%+v, %v), want nil metadata and an error", metadata, err)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type failingBody struct {
	closed bool
}

func (b *failingBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (b *failingBody) Close() error             { b.closed = true; return nil }

func TestFetchProtectedResourceMetadataReadError(t *testing.T) {
	body := &failingBody{}
	client := &PDSClient{client: httpclient.NewHttpClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: body}, nil
	}))}
	metadata, err := client.FetchProtectedResourceMetadata(context.Background(), "https://pds.example")
	if !errors.Is(err, io.ErrUnexpectedEOF) || metadata != nil {
		t.Fatalf("got (%+v, %v), want nil metadata and read error", metadata, err)
	}
	if !body.closed {
		t.Error("response body was not closed")
	}
}

func TestFetchProtectedResourceMetadataContentType(t *testing.T) {
	for _, tt := range []struct {
		contentType string
		valid       bool
	}{
		{"application/json", true},
		{"application/json; charset=utf-8", true},
		{"Application/JSON", true},
		{"", false},
		{"text/plain", false},
		{"text/html", false},
		{"application/jsonp", false},
		{"application/json; charset", false},
	} {
		t.Run(tt.contentType, func(t *testing.T) {
			body := io.NopCloser(strings.NewReader(`{"resource":"https://pds.example","authorization_servers":["https://auth.example"]}`))
			client := &PDSClient{client: httpclient.NewHttpClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {tt.contentType}},
					Body:       body,
				}, nil
			}))}
			metadata, err := client.FetchProtectedResourceMetadata(context.Background(), "https://pds.example")
			if tt.valid {
				if err != nil || metadata == nil {
					t.Fatalf("got (%+v, %v), want valid metadata", metadata, err)
				}
			} else if err == nil || metadata != nil || !strings.Contains(err.Error(), "expected Content-Type application/json") {
				t.Fatalf("got (%+v, %v), want Content-Type error", metadata, err)
			}
		})
	}
}

type trackedMetadataBody struct {
	io.Reader
	bytesRead int
	closed    bool
}

func (b *trackedMetadataBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	b.bytesRead += n
	return n, err
}

func (b *trackedMetadataBody) Close() error {
	b.closed = true
	return nil
}

func TestFetchProtectedResourceMetadataSizeLimit(t *testing.T) {
	const document = `{"resource":"https://pds.example","authorization_servers":["https://auth.example"]}`
	for _, tt := range []struct {
		name          string
		size          int
		contentLength int64
	}{
		{"below limit", maxProtectedResourceMetadataSize - 1, -1},
		{"exactly at limit", maxProtectedResourceMetadataSize, -1},
		{"one byte over limit", maxProtectedResourceMetadataSize + 1, -1},
		{"oversized unknown length", maxProtectedResourceMetadataSize * 2, -1},
		{"oversized declared length", maxProtectedResourceMetadataSize * 2, maxProtectedResourceMetadataSize * 2},
		{"oversized misleading length", maxProtectedResourceMetadataSize * 2, int64(len(document))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Padding keeps the JSON valid so rejection must be due to size.
			body := &trackedMetadataBody{Reader: io.MultiReader(
				strings.NewReader(document),
				strings.NewReader(strings.Repeat(" ", tt.size-len(document))),
			)}
			client := &PDSClient{client: httpclient.NewHttpClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    http.StatusOK,
					Header:        http.Header{"Content-Type": {"application/json"}},
					ContentLength: tt.contentLength,
					Body:          body,
				}, nil
			}))}
			metadata, err := client.FetchProtectedResourceMetadata(context.Background(), "https://pds.example")
			if tt.size <= maxProtectedResourceMetadataSize {
				if err != nil || metadata == nil {
					t.Fatalf("got (%+v, %v), want valid metadata", metadata, err)
				}
			} else if err == nil || metadata != nil || !strings.Contains(err.Error(), "response body exceeds") {
				t.Fatalf("got (%+v, %v), want response size error", metadata, err)
			}
			if body.bytesRead > maxProtectedResourceMetadataSize+1 {
				t.Errorf("read %d bytes, exceeding bounded read", body.bytesRead)
			}
			if !body.closed {
				t.Error("response body was not closed")
			}
		})
	}
}

func TestFetchProtectedResourceMetadataDefaultTimeout(t *testing.T) {
	started := time.Now()
	client := &PDSClient{client: httpclient.NewHttpClient(roundTripFunc(func(req *http.Request) (*http.Response, error) {
		deadline, ok := req.Context().Deadline()
		if !ok {
			t.Fatal("request context has no deadline")
		}
		if deadline.Before(started.Add(9*time.Second)) || deadline.After(time.Now().Add(10*time.Second)) {
			t.Fatalf("request deadline = %v, want approximately 10 seconds from start", deadline)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"resource":"https://pds.example","authorization_servers":["https://auth.example"]}`)),
		}, nil
	}))}
	if _, err := client.FetchProtectedResourceMetadata(context.Background(), "https://pds.example"); err != nil {
		t.Fatal(err)
	}
}

func TestFetchProtectedResourceMetadataRequestErrors(t *testing.T) {
	client := &PDSClient{}
	if _, err := client.FetchProtectedResourceMetadata(context.Background(), "://invalid"); err == nil {
		t.Fatal("expected invalid URL error")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.FetchProtectedResourceMetadata(ctx, "https://pds.example"); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}

	transportErr := errors.New("transport failure")
	client.client = httpclient.NewHttpClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, transportErr
	}))
	if _, err := client.FetchProtectedResourceMetadata(context.Background(), "https://pds.example"); !errors.Is(err, transportErr) {
		t.Fatalf("got %v, want transport failure", err)
	} else if !strings.Contains(err.Error(), "fetch protected resource metadata") {
		t.Fatalf("error missing operation context: %v", err)
	}
}
