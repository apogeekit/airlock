package client

import (
	"context"
	"net"
	"net/http"
	"testing"

	"github.com/apogeekit/airlock/httpclient"
)

func TestNewATProtoOAuthClientRequiresDependencies(t *testing.T) {
	if client, err := NewATProtoOAuthClient(nil, net.DefaultResolver); client != nil || err == nil {
		t.Errorf("NewATProtoOAuthClient with no HTTP client = (%v, %v), want a nil client and an error", client, err)
	}
	if client, err := NewATProtoOAuthClient(httpclient.NewHttpClient(nil), nil); client != nil || err == nil {
		t.Errorf("NewATProtoOAuthClient with no TXT resolver = (%v, %v), want a nil client and an error", client, err)
	}
}

func newHTTPOnlyTestClient(t *testing.T, transport http.RoundTripper) *atProtoOAuthClient {
	t.Helper()
	resolver := txtResolverFunc(func(context.Context, string) ([]string, error) {
		t.Fatal("unexpected TXT lookup")
		return nil, nil
	})
	return &atProtoOAuthClient{httpClient: httpclient.NewHttpClient(transport), resolver: resolver}
}
