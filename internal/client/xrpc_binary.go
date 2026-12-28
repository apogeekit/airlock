package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"unicode"
)

// MaxBinarySize caps the input or output buffered by a binary XRPC call.
const MaxBinarySize = 64 << 20 // 64 MiB

func (c *Client) QueryBytes(ctx context.Context, sessionID, nsid string, params url.Values, maxBytes int64) ([]byte, string, error) {
	if !validBinaryLimit(maxBytes) {
		return nil, "", &XRPCError{ErrorCode: "InvalidRequest", Message: "invalid binary response limit"}
	}
	result, err := c.xrpc(ctx, sessionID, nsid, xrpcRequest{method: http.MethodGet, params: params, binaryLimit: maxBytes})
	return result.data, result.contentType, err
}

func (c *Client) ProcedureBytes(ctx context.Context, sessionID, nsid, contentType string, body []byte, maxBytes int64) (json.RawMessage, error) {
	if !validBinaryLimit(maxBytes) || len(body) == 0 || int64(len(body)) > maxBytes {
		return nil, &XRPCError{ErrorCode: "InvalidRequest", Message: "invalid binary input size or limit"}
	}
	if !validBinaryContentType(contentType) {
		return nil, &XRPCError{ErrorCode: "InvalidRequest", Message: "invalid binary input content type"}
	}
	result, err := c.xrpc(ctx, sessionID, nsid, xrpcRequest{
		method: http.MethodPost, contentType: contentType, body: string(body), binaryLimit: maxBytes,
	})
	return result.data, err
}

func validBinaryLimit(maxBytes int64) bool {
	return maxBytes > 0 && maxBytes <= MaxBinarySize
}

func validBinaryContentType(value string) bool {
	// HTTP permits horizontal tabs in parameter whitespace.
	for _, r := range value {
		if r != '\t' && unicode.IsControl(r) {
			return false
		}
	}
	// ParseMediaType also accepts bare tokens such as "attachment".
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && strings.Contains(mediaType, "/") && !strings.Contains(mediaType, "*")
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
	if len(resp.Header.Values("Content-Type")) != 1 || !validBinaryContentType(contentType) {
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
