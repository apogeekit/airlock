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

// MaxBinarySize (64 MiB) is the largest per-call byte limit for QueryBytes and
// ProcedureBytes. Both methods buffer the binary payload in memory.
const MaxBinarySize = client.MaxBinarySize

// QueryBytes makes an authenticated XRPC GET to the session's verified PDS.
// It requires HTTP 200 with identity encoding and returns the complete
// body and the PDS's Content-Type, including parameters.
// Both are untrusted. Choose the NSID and a limit from 1 to MaxBinarySize in
// application code. On error no bytes or content type are returned.
// Set a context deadline for the whole transfer. Without one, each
// request times out after ten seconds.
func (c *Client) QueryBytes(ctx context.Context, sessionID, nsid string, params url.Values, maxBytes int64) (body []byte, contentType string, err error) {
	return c.core.QueryBytes(ctx, sessionID, nsid, params, maxBytes)
}

// ProcedureBytes makes an authenticated XRPC POST to the session's verified PDS.
// It sends a nonempty body with a concrete Content-Type and sets Content-Length
// to len(body). It returns JSON or nil for an empty success, as in Procedure.
// maxBytes limits the input and must be between 1 and MaxBinarySize.
// As with [Client.QueryBytes], a context deadline replaces the default
// ten-second transfer timeout.
// Authorize and bound the input before buffering it. Check the outcome
// before repeating a failed write.
func (c *Client) ProcedureBytes(ctx context.Context, sessionID, nsid, contentType string, body []byte, maxBytes int64) (json.RawMessage, error) {
	return c.core.ProcedureBytes(ctx, sessionID, nsid, contentType, body, maxBytes)
}
