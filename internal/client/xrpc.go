package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/apogeekit/airlock/internal/commons"
	"github.com/apogeekit/airlock/internal/model"
	"github.com/apogeekit/airlock/storage"
)

const (
	maxXRPCResponseSize = 1 << 20  // 1 MiB of JSON
	MaxBinarySize       = 64 << 20 // 64 MiB
)

// XRPCError exposes the HTTP status and the PDS's error and message fields.
type XRPCError = model.XRPCError

type xrpcRequest struct {
	method      string
	params      url.Values
	contentType string
	body        string // immutable snapshot across attempts
	binaryLimit int64  // zero selects a JSON response
}

type xrpcResult struct {
	data        []byte
	contentType string
}

func (c *Client) Query(ctx context.Context, sessionID, nsid string, params url.Values) (json.RawMessage, error) {
	result, err := c.xrpc(ctx, sessionID, nsid, xrpcRequest{method: http.MethodGet, params: params})
	return result.data, err
}

func (c *Client) Procedure(ctx context.Context, sessionID, nsid string, body json.RawMessage) (json.RawMessage, error) {
	if body != nil && (!utf8.Valid(body) || !json.Valid(body)) {
		return nil, &XRPCError{ErrorCode: "InvalidRequest", Message: "invalid JSON procedure input"}
	}
	result, err := c.xrpc(ctx, sessionID, nsid, xrpcRequest{
		method: http.MethodPost, contentType: "application/json", body: string(body),
	})
	return result.data, err
}

func (c *Client) QueryBytes(ctx context.Context, sessionID, nsid string, params url.Values, maxBytes int64) ([]byte, string, error) {
	if maxBytes < 1 || maxBytes > MaxBinarySize {
		return nil, "", &XRPCError{ErrorCode: "InvalidRequest", Message: "invalid binary response limit"}
	}
	result, err := c.xrpc(ctx, sessionID, nsid, xrpcRequest{method: http.MethodGet, params: params, binaryLimit: maxBytes})
	return result.data, result.contentType, err
}

func (c *Client) ProcedureBytes(ctx context.Context, sessionID, nsid, contentType string, body []byte, maxBytes int64) (json.RawMessage, error) {
	if maxBytes < 1 || maxBytes > MaxBinarySize || len(body) == 0 || int64(len(body)) > maxBytes {
		return nil, &XRPCError{ErrorCode: "InvalidRequest", Message: "invalid binary input size or limit"}
	}
	if !validContentType(contentType) {
		return nil, &XRPCError{ErrorCode: "InvalidRequest", Message: "invalid binary input content type"}
	}
	result, err := c.xrpc(ctx, sessionID, nsid, xrpcRequest{
		method: http.MethodPost, contentType: contentType, body: string(body),
	})
	return result.data, err
}

func validContentType(value string) bool {
	// ParseMediaType also accepts bare tokens such as "attachment".
	if strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && strings.Contains(mediaType, "/") && !strings.Contains(mediaType, "*")
}

func (r xrpcRequest) requestFactory(endpoint string) requestFactory {
	return func(ctx context.Context) (*http.Request, error) {
		// A nil body or http.NoBody lets net/http replay a signed GET on
		// connection loss. Give every attempt its own non-rewindable reader.
		input := io.NopCloser(strings.NewReader(r.body))
		req, err := http.NewRequestWithContext(ctx, r.method, endpoint, input)
		if err != nil {
			return nil, err
		}
		req.ContentLength = int64(len(r.body))
		if r.binaryLimit > 0 {
			req.Header.Set("Accept", "*/*")
			// Keep the wire length and the size of the returned bytes comparable.
			req.Header.Set("Accept-Encoding", "identity")
		} else {
			req.Header.Set("Accept", "application/json")
		}
		if r.body != "" {
			req.Header.Set("Content-Type", r.contentType)
		}
		return req, nil
	}
}

func (c *Client) xrpc(ctx context.Context, sessionID, nsid string, req xrpcRequest) (xrpcResult, error) {
	nsid, err := commons.NormalizeNSID(nsid)
	if err != nil {
		return xrpcResult{}, &XRPCError{ErrorCode: "InvalidRequest", Message: err.Error()}
	}
	store, ok := c.sessionStore.(storage.PDSNonceStore)
	if !ok {
		return xrpcResult{}, errors.New("XRPC requires WithSessionStore with atomic PDS nonce updates")
	}
	session, err := c.GetSession(ctx, sessionID)
	if err != nil {
		return xrpcResult{}, err
	}
	pds := session.AuthorizationContext.Identity.PDS
	endpoint, err := commons.ParsePDSOrigin(pds)
	if err != nil {
		return xrpcResult{}, errors.New("XRPC: invalid session PDS origin")
	}
	endpoint.Path = "/xrpc/" + nsid
	endpoint.RawQuery = req.params.Encode()
	build := req.requestFactory(endpoint.String())

	// Refreshing the token must not reset the nonce retry limit.
	var retriedNonce, refreshed bool
	for {
		resp, err := c.sendDPoPRequest(ctx, session.DPoPKey(), session.DPoPNonces(), session.AccessToken, build)
		if err != nil {
			return xrpcResult{}, err
		}
		// Buffer downloads before the atomic login check so a logout or
		// replacement during the read discards the bytes. Challenges and
		// errors always take the normal, separately bounded XRPC path.
		download := req.binaryLimit > 0 && resp.StatusCode >= 200 && resp.StatusCode < 300
		var result xrpcResult
		if download {
			result, err = readBinaryResponse(resp, req.binaryLimit)
		}
		// Persist before retrying so logout or a replacement login stops the replay.
		if storeErr := store.UpdatePDSNonce(ctx, sessionID, session, resp.Header.Get("DPoP-Nonce")); storeErr != nil {
			resp.Body.Close()
			return xrpcResult{}, fmt.Errorf("store PDS nonce: %w", sessionStoreError(storeErr))
		}
		if download {
			resp.Body.Close()
			return result, err
		}

		switch resourceDPoPError(resp) {
		case "use_dpop_nonce":
			if !retriedNonce {
				resp.Body.Close()
				retriedNonce = true
				continue
			}
		case "invalid_token":
			if refreshed || !session.CanRefresh() {
				defer resp.Body.Close()
				return xrpcResult{}, requireLogin(readXRPCError(resp))
			}
			resp.Body.Close()
			session, err = c.refreshStoredSession(ctx, sessionID, session, true)
			if err != nil {
				return xrpcResult{}, err
			}
			if session.AuthorizationContext.Identity.PDS != pds {
				return xrpcResult{}, requireLogin(storage.ErrSessionChanged)
			}
			refreshed = true
			continue
		}
		data, err := readXRPCResponse(resp, req.method)
		return xrpcResult{data: data}, err
	}
}

func readBinaryResponse(resp *http.Response, maxBytes int64) (xrpcResult, error) {
	if resp.StatusCode != http.StatusOK {
		return xrpcResult{}, errors.New("expected HTTP 200 for binary XRPC response")
	}
	for _, encoding := range resp.Header.Values("Content-Encoding") {
		if !strings.EqualFold(encoding, "identity") {
			return xrpcResult{}, errors.New("unexpected binary XRPC content encoding")
		}
	}
	contentType := resp.Header.Get("Content-Type")
	if len(resp.Header.Values("Content-Type")) != 1 || !validContentType(contentType) {
		return xrpcResult{}, errors.New("invalid binary XRPC response content type")
	}
	if resp.ContentLength > maxBytes {
		return xrpcResult{}, fmt.Errorf("response body exceeds %d bytes", maxBytes)
	}
	data, err := readLimitedResponseBody(resp.Body, maxBytes)
	if err != nil {
		return xrpcResult{}, err
	}
	if resp.ContentLength >= 0 && int64(len(data)) != resp.ContentLength {
		return xrpcResult{}, errors.New("binary XRPC response length mismatch")
	}
	return xrpcResult{data: data, contentType: contentType}, nil
}

func readXRPCResponse(resp *http.Response, method string) (json.RawMessage, error) {
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, readXRPCError(resp)
	}
	data, err := readLimitedResponseBody(resp.Body, maxXRPCResponseSize)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 && (method == http.MethodPost || resp.StatusCode == http.StatusNoContent) {
		return nil, nil
	}
	if err := checkJSONContentType(resp); err != nil {
		return nil, err
	}
	if !utf8.Valid(data) || !json.Valid(data) {
		return nil, errors.New("invalid JSON in XRPC response")
	}
	return data, nil
}

func readXRPCError(resp *http.Response) error {
	data, err := readLimitedResponseBody(resp.Body, maxOAuthErrorSize)
	failure := model.ParseXRPCError(resp.StatusCode, data)
	if failure.ErrorCode == "" {
		failure.ErrorCode = resourceDPoPError(resp)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", failure, err)
	}
	return failure
}
