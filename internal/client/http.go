package client

import (
	"errors"
	"log/slog"
	"net/http"
	"time"
)

const defaultTimeout = 10 * time.Second

var (
	ErrRedirect      = errors.New("HTTP redirects are not allowed")
	ErrHTTPSRequired = errors.New("HTTP requests must use HTTPS")
)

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
