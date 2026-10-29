package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchProtectedResourceMetadata(t *testing.T) {
	for _, suffix := range []string{"", "/", "/.well-known/oauth-protected-resource"} {
		t.Run(suffix, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/.well-known/oauth-protected-resource" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				if got := r.Header.Get("Accept"); got != "application/json" {
					t.Errorf("Accept = %q, want application/json", got)
				}
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"resource":"https://pds.example","authorization_servers":["https://auth.example"]}`)
			}))
			defer server.Close()

			client := &PDSClient{client: server.Client()}
			metadata, err := client.FetchProtectedResourceMetadata(context.Background(), server.URL+suffix)
			if err != nil {
				t.Fatal(err)
			}
			if metadata.Resource != "https://pds.example" || len(metadata.AuthorizationServers) != 1 || metadata.AuthorizationServers[0] != "https://auth.example" {
				t.Fatalf("unexpected metadata: %+v", metadata)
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
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				io.WriteString(w, tt.body)
			}))
			defer server.Close()

			// A zero-value client uses http.DefaultClient.
			client := &PDSClient{}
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
	client := &PDSClient{client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	})}}
	metadata, err := client.FetchProtectedResourceMetadata(context.Background(), "https://pds.example")
	if !errors.Is(err, io.ErrUnexpectedEOF) || metadata != nil {
		t.Fatalf("got (%+v, %v), want nil metadata and read error", metadata, err)
	}
	if !body.closed {
		t.Error("response body was not closed")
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
	client.client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, transportErr
	})}
	if _, err := client.FetchProtectedResourceMetadata(context.Background(), "https://pds.example"); !errors.Is(err, transportErr) {
		t.Fatalf("got %v, want transport failure", err)
	} else if !strings.Contains(err.Error(), "fetch protected resource metadata") {
		t.Fatalf("error missing operation context: %v", err)
	}
}
