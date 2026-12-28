package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/apogeekit/airlock/internal/commons"
	"github.com/apogeekit/airlock/internal/model"
	"github.com/apogeekit/airlock/storage"
)

const maxXRPCResponseSize = 1 << 20 // 1 MiB of JSON

// XRPCError exposes the HTTP status and the PDS's error and message fields.
type XRPCError = model.XRPCError

type xrpcRequest struct {
	method      string
	params      url.Values
	contentType string
	body        string // immutable snapshot across attempts
	binaryLimit int64  // zero for JSON, otherwise the upload or download limit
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

func (r xrpcRequest) isDownload() bool {
	return r.method == http.MethodGet && r.binaryLimit > 0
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
		if r.isDownload() {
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
	do := c.httpClient.Do
	if req.binaryLimit > 0 {
		do = c.httpClient.DoTransfer
	}

	// Refreshing the token must not reset the nonce retry limit.
	var retriedNonce, refreshed bool
	for {
		resp, err := sendDPoPRequest(ctx, do, session.DPoPKey(), session.DPoPNonces(), session.AccessToken, build)
		if err != nil {
			return xrpcResult{}, err
		}
		// Persist the nonce before a slow body can exhaust the caller's deadline.
		// This atomic login check also stops retries after logout or replacement.
		if storeErr := store.UpdatePDSNonce(ctx, sessionID, session, resp.Header.Get("DPoP-Nonce")); storeErr != nil {
			resp.Body.Close()
			return xrpcResult{}, fmt.Errorf("store PDS nonce: %w", sessionStoreError(storeErr))
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			result, err := req.readSuccess(resp)
			resp.Body.Close()
			if err != nil {
				return xrpcResult{}, err
			}
			// Check the login after the read without overwriting a newer nonce.
			current, err := c.loadSession(ctx, sessionID)
			if err != nil {
				return xrpcResult{}, err
			}
			if !session.SameLogin(current) || current.AuthorizationContext.Identity.PDS != pds {
				return xrpcResult{}, requireLogin(storage.ErrSessionChanged)
			}
			return result, nil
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
		defer resp.Body.Close()
		return xrpcResult{}, readXRPCError(resp)
	}
}

func (r xrpcRequest) readSuccess(resp *http.Response) (xrpcResult, error) {
	if r.isDownload() {
		return readBinaryResponse(resp, r.binaryLimit)
	}
	data, err := readLimitedResponseBody(resp.Body, maxXRPCResponseSize)
	if err != nil {
		return xrpcResult{}, err
	}
	if len(data) == 0 && (r.method == http.MethodPost || resp.StatusCode == http.StatusNoContent) {
		return xrpcResult{}, nil
	}
	if err := checkJSONContentType(resp); err != nil {
		return xrpcResult{}, err
	}
	if !utf8.Valid(data) || !json.Valid(data) {
		return xrpcResult{}, errors.New("invalid JSON in XRPC response")
	}
	return xrpcResult{data: data}, nil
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
