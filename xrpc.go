package airlock

import (
	"context"
	"encoding/json"
	"net/url"

	"github.com/apogeekit/airlock/internal/client"
)

// Query makes an authenticated XRPC GET to the session's verified PDS.
// Use a Lexicon NSID selected by your application. params may be nil.
func (c *Client) Query(ctx context.Context, sessionID, nsid string, params url.Values) (json.RawMessage, error) {
	return c.core.Query(ctx, sessionID, nsid, params)
}

// Procedure makes an authenticated XRPC POST. Use nil for a procedure
// without input. A failure after sending may leave the outcome unknown.
// Check the result before submitting a write again.
func (c *Client) Procedure(ctx context.Context, sessionID, nsid string, body json.RawMessage) (json.RawMessage, error) {
	return c.core.Procedure(ctx, sessionID, nsid, body)
}

// MaxBinarySize (64 MiB) is the largest per-call byte limit for [Client.Upload]
// and [Client.Download]. Both methods buffer the binary payload in memory.
const MaxBinarySize = client.MaxBinarySize

// Download runs an authenticated XRPC query on the session's verified PDS
// and returns the binary response body and its Content-Type. The GET
// request uses params as query parameters. Pass nil if none are needed.
//
// Choose the Lexicon NSID and a maxBytes limit from 1 to [MaxBinarySize]
// in application code. Download requires HTTP 200 with identity encoding.
// Treat the bytes and media type, including parameters, as untrusted.
// On error, Download returns no bytes or content type.
//
// Set a context deadline for the whole transfer. Without one, each request
// times out after ten seconds.
func (c *Client) Download(ctx context.Context, sessionID, nsid string, params url.Values, maxBytes int64) (body []byte, contentType string, err error) {
	return c.core.Download(ctx, sessionID, nsid, params, maxBytes)
}

// Upload sends raw bytes to an authenticated XRPC procedure on the session's
// verified PDS. It returns the JSON reply or nil for an empty success.
//
// Choose the Lexicon NSID and a maxBytes limit from 1 to [MaxBinarySize]
// in application code. Authorize and bound the input before buffering it.
// The POST requires a nonempty body and a concrete media type in contentType.
// Upload sets Content-Length to len(body).
//
// As with [Client.Download], a context deadline replaces the default
// ten-second transfer timeout. Check the outcome before repeating a failed
// write.
func (c *Client) Upload(ctx context.Context, sessionID, nsid, contentType string, body []byte, maxBytes int64) (json.RawMessage, error) {
	return c.core.Upload(ctx, sessionID, nsid, contentType, body, maxBytes)
}
