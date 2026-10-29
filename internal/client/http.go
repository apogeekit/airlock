package client

import (
	"errors"
	"net/http"
)

var ErrRedirect = errors.New("HTTP redirects are not allowed")

type Client struct {
	transport http.RoundTripper
}

func New() *Client {
	return NewWithTransport(nil)
}

func NewWithTransport(transport http.RoundTripper) *Client {
	return &Client{transport: transport}
}

func (c *Client) Do(req *http.Request) (*http.Response, error) {
	httpClient := http.Client{
		Transport: c.transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return ErrRedirect
		},
	}
	return httpClient.Do(req)
}
