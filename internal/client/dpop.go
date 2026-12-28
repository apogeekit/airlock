package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/apogeekit/airlock/internal/model"
)

const (
	maxDPoPAttempts   = 2 // Client policy: one request and one nonce-driven retry.
	maxOAuthErrorSize = 64 << 10

	dpopHeader              = "DPoP"
	authorizationHeader     = "Authorization"
	dpopAuthorizationPrefix = dpopHeader + " "
)

// requestFactory builds a fresh request, including its body and any client
// assertion, for each attempt. The method and destination must stay the same.
// The executor sets DPoP and Authorization, not the factory.
type requestFactory func(ctx context.Context) (*http.Request, error)

type requestFailure struct {
	cause     error
	uncertain bool
}

func (e *requestFailure) Error() string { return "DPoP request failed" }
func (e *requestFailure) Unwrap() error { return e.cause }

func dispatchFailure(err error) error {
	var dns *net.DNSError
	var op *net.OpError
	unsent := errors.As(err, &dns) || (errors.As(err, &op) && op.Op == "dial")
	return &requestFailure{cause: err, uncertain: !unsent}
}

// sendDPoPRequest retries authorization-server nonce challenges once.
// The caller handles PDS challenges and closes the returned response body.
func sendDPoPRequest(
	ctx context.Context,
	do func(*http.Request) (*http.Response, error),
	key *ecdsa.PrivateKey,
	nonces *model.DPoPNonceStore,
	accessToken string,
	buildRequest requestFactory,
) (*http.Response, error) {
	if nonces == nil || buildRequest == nil {
		return nil, errors.New("DPoP requires a nonce store and a request factory")
	}

	var method string
	var target url.URL
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		req, err := buildRequest(ctx)
		switch {
		case err != nil:
			err = fmt.Errorf("build DPoP request: %w", err)
		case ctx.Err() != nil:
			err = ctx.Err()
		case req == nil || req.URL == nil:
			err = errors.New("DPoP request requires a URL")
		case req.URL.Opaque != "" || (req.Host != "" && req.Host != req.URL.Host):
			err = errors.New("DPoP request must not override the URL destination")
		case attempt > 1 && (req.Method != method || *req.URL != target):
			err = errors.New("DPoP retry changed the request method or destination")
		default:
			// Snapshot the full URL by value, including the query omitted from htu.
			method, target = req.Method, *req.URL
			err = setDPoPHeaders(req, key, nonces, accessToken)
		}
		if err != nil {
			// Do has not taken ownership of the request body yet.
			if req != nil && req.Body != nil {
				req.Body.Close()
			}
			return nil, err
		}

		resp, err := do(req.WithContext(ctx))
		if err != nil {
			return nil, dispatchFailure(err)
		}
		if err := ctx.Err(); err != nil {
			resp.Body.Close()
			return nil, &requestFailure{cause: err, uncertain: true}
		}
		// AT Protocol requires DPoP-Nonce on every response to a request
		// with a DPoP proof, even on success.
		// See https://atproto.com/specs/oauth#demonstrating-proof-of-possession-d-po-p.
		nonce, err := extractDPoPNonce(resp)
		if err == nil {
			err = nonces.Set(target.String(), nonce)
		}
		if err != nil {
			defer resp.Body.Close()
			if accessToken != "" && resp.StatusCode >= http.StatusBadRequest {
				return nil, fmt.Errorf("invalid DPoP-Nonce: %w: %w", err, readXRPCError(resp))
			}
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil, fmt.Errorf("invalid DPoP-Nonce: %w", &requestFailure{cause: err, uncertain: true})
			}
			if resp.StatusCode >= http.StatusBadRequest {
				// Reject a missing nonce, but don't lose a definitive OAuth rejection.
				return nil, fmt.Errorf("%w: %w", err, readOAuthError(resp))
			}
			return nil, err
		}
		// A PDS's 400 JSON body must never authorize a procedure replay.
		if accessToken != "" || attempt == maxDPoPAttempts {
			return resp, nil
		}
		challenge, err := isAuthorizationNonceChallenge(resp)
		if err != nil {
			resp.Body.Close()
			return nil, err
		}
		if !challenge {
			return resp, nil
		}
		resp.Body.Close()
	}
}

func setDPoPHeaders(req *http.Request, key *ecdsa.PrivateKey, nonces *model.DPoPNonceStore, accessToken string) error {
	targetURL := req.URL.String()
	nonce, err := nonces.Get(targetURL)
	if err != nil {
		return err
	}
	proof, err := model.SignDPoPProof(key, req.Method, targetURL, nonce, accessToken, time.Now())
	if err != nil {
		return err
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	// Header.Set and Header.Del only affect canonical keys. A factory can
	// also populate the map directly, so clear all spellings of both headers.
	for name := range req.Header {
		if strings.EqualFold(name, authorizationHeader) || strings.EqualFold(name, dpopHeader) {
			delete(req.Header, name)
		}
	}
	req.Header.Set(dpopHeader, proof)
	if accessToken != "" {
		req.Header.Set(authorizationHeader, dpopAuthorizationPrefix+accessToken)
	}
	return nil
}

// The authorization server signals a nonce challenge in JSON (RFC 9449 §8.1).
func isAuthorizationNonceChallenge(resp *http.Response) (bool, error) {
	if resp.StatusCode != http.StatusBadRequest {
		return false, nil
	}
	data, err := readLimitedResponseBody(resp.Body, maxOAuthErrorSize)
	if err != nil {
		return false, err
	}
	// Replay the original bytes and keep Close tied to the transport body.
	resp.Body = struct {
		io.Reader
		io.Closer
	}{bytes.NewReader(data), resp.Body}

	code, err := parseOAuthErrorCode(data)
	return code == "use_dpop_nonce", err
}

func parseOAuthErrorCode(data []byte) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	code, err := decodeOAuthErrorCode(decoder)
	if err != nil {
		return "", errors.New("invalid OAuth error response")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return "", errors.New("unexpected trailing data in OAuth error response")
	}
	return code, nil
}

// A map would silently keep the last "error" value. Only a single, exact
// top-level member can authorize a retry.
func decodeOAuthErrorCode(decoder *json.Decoder) (string, error) {
	token, err := decoder.Token()
	if err != nil {
		return "", err
	}
	if token == nil { // JSON null carries no error code.
		return "", nil
	}
	if token != json.Delim('{') {
		return "", errors.New("expected a JSON object")
	}
	var code string
	var seenError bool
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return "", err
		}
		var value any
		if err := decoder.Decode(&value); err != nil {
			return "", err
		}
		if name != "error" {
			continue
		}
		if seenError {
			return "", errors.New(`duplicate JSON member "error"`)
		}
		seenError = true
		code, _ = value.(string)
	}
	_, err = decoder.Token() // Closing brace.
	return code, err
}
