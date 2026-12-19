package airlock

import (
	"context"
	"encoding/json"
	"net/url"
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
