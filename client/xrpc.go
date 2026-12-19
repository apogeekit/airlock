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

	"github.com/apogeekit/airlock/commons"
	"github.com/apogeekit/airlock/model"
	"github.com/apogeekit/airlock/storage"
)

const maxXRPCResponseSize = 1 << 20 // 1 MiB

// XRPCError exposes the HTTP status and the PDS's error and message fields.
type XRPCError = model.XRPCError

func (c *atProtoOAuthClient) Query(ctx context.Context, sessionID, nsid string, params url.Values) (json.RawMessage, error) {
	return c.xrpc(ctx, sessionID, http.MethodGet, nsid, params, nil)
}

func (c *atProtoOAuthClient) Procedure(ctx context.Context, sessionID, nsid string, body json.RawMessage) (json.RawMessage, error) {
	if body != nil && (!utf8.Valid(body) || !json.Valid(body)) {
		return nil, &XRPCError{ErrorCode: "InvalidRequest", Message: "invalid JSON procedure input"}
	}
	return c.xrpc(ctx, sessionID, http.MethodPost, nsid, nil, body)
}

func buildXRPCRequestFactory(method, endpoint, body string) RequestFactory {
	return func(ctx context.Context) (*http.Request, error) {
		// A nil body or http.NoBody lets net/http replay a signed GET on
		// connection loss. Give every attempt its own non-rewindable reader.
		input := io.NopCloser(strings.NewReader(body))
		req, err := http.NewRequestWithContext(ctx, method, endpoint, input)
		if err != nil {
			return nil, err
		}
		req.ContentLength = int64(len(body))
		req.Header.Set("Accept", "application/json")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	}
}

func (c *atProtoOAuthClient) xrpc(ctx context.Context, sessionID, method, nsid string, params url.Values, body json.RawMessage) (json.RawMessage, error) {
	nsid, err := commons.NormalizeNSID(nsid)
	if err != nil {
		return nil, &XRPCError{ErrorCode: "InvalidRequest", Message: err.Error()}
	}
	store, ok := c.sessionStore.(storage.PDSNonceStore)
	if !ok {
		return nil, errors.New("XRPC requires WithSessionStore with atomic PDS nonce updates")
	}
	session, err := c.GetSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	pds := session.AuthorizationContext.Identity.PDS
	endpoint, err := commons.ParsePDSOrigin(pds)
	if err != nil {
		return nil, errors.New("XRPC: invalid session PDS origin")
	}
	endpoint.Path = "/xrpc/" + nsid
	endpoint.RawQuery = params.Encode()
	build := buildXRPCRequestFactory(method, endpoint.String(), string(body))

	// Refreshing the token must not reset the nonce retry limit.
	var retriedNonce, refreshed bool
	for {
		resp, err := c.sendDPoPRequest(ctx, session.DPoPKey(), session.DPoPNonces(), session.AccessToken, build)
		if err != nil {
			return nil, err
		}
		// Persist before retrying so logout or a replacement login stops the replay.
		if err := store.UpdatePDSNonce(ctx, sessionID, session, resp.Header.Get("DPoP-Nonce")); err != nil {
			resp.Body.Close()
			return nil, fmt.Errorf("store PDS nonce: %w", sessionStoreError(err))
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
				return nil, requireLogin(readXRPCError(resp))
			}
			resp.Body.Close()
			session, err = c.refreshStoredSession(ctx, sessionID, session, true)
			if err != nil {
				return nil, err
			}
			if session.AuthorizationContext.Identity.PDS != pds {
				return nil, requireLogin(storage.ErrSessionChanged)
			}
			refreshed = true
			continue
		}
		return readXRPCResponse(resp, method)
	}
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
