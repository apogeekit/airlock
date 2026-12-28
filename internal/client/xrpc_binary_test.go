package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apogeekit/airlock/internal/httpclient"
	"github.com/apogeekit/airlock/internal/model"
	"github.com/apogeekit/airlock/storage"
)

const (
	uploadBlob = "com.atproto.repo.uploadBlob"
	publicBlob = "com.atproto.sync.getBlob"
	spaceBlob  = "com.atproto.space.getBlob"
)

func TestBinaryXRPC(t *testing.T) {
	const (
		did   = "did:web:alice.example.com"
		cid   = "bafkreihs7rwtxfrcz5bnn5bzzoahhh7qjx2yqmv6ffhvz4o6x2wdpomeie"
		space = "at:space/" + did + "/com.example.photos/self"
	)
	// Exercise both directions above the JSON limit, including non-UTF-8.
	payload := bytes.Repeat([]byte{0x00, 0xff}, maxXRPCResponseSize/2+1)
	limit := int64(len(payload))
	ref := fmt.Sprintf(`{"blob":{"$type":"blob","ref":{"$link":"%s"},"mimeType":"image/png","size":%d}}`, cid, limit)
	ctx := t.Context()
	ids := map[string]bool{}
	var original *model.Session
	var attempts, grants int
	transport := func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()
		proof := verifyDPoPProof(t, req.Header.Get("DPoP"), &original.DPoPKey().PublicKey)
		if ids[proof.JWTID] || proof.JWTID == "" || req.GetBody != nil || req.Body == http.NoBody {
			t.Fatal("reused proof or rewindable request")
		}
		ids[proof.JWTID] = true
		if req.URL.String() == tokenEndpoint {
			grants++
			if req.PostFormValue("refresh_token") != original.RefreshToken || proof.Nonce != "from-login" {
				t.Fatal("wrong refresh grant")
			}
			return xrpcResponse(200, "rotated", "", tokenResponseJSON), nil
		}
		token := original.AccessToken
		if attempts >= 2 {
			token = "sensitive-access"
		}
		nonce := ""
		if attempts > 0 {
			nonce = fmt.Sprintf("pds-%d", attempts)
		}
		sum := sha256.Sum256([]byte(token))
		if proof.Nonce != nonce || proof.TargetURI != xrpcPDS+req.URL.Path || proof.HTTPMethod != req.Method ||
			proof.AccessTokenHash != base64.RawURLEncoding.EncodeToString(sum[:]) || req.Header.Get("Authorization") != "DPoP "+token {
			t.Fatal("incorrect token, proof binding or persisted nonce")
		}
		input, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatal(err)
		}
		attempts++
		next := fmt.Sprintf("pds-%d", attempts)
		if attempts <= 3 {
			if req.Method != "POST" || req.URL.String() != xrpcPDS+"/xrpc/"+uploadBlob || req.ContentLength != limit ||
				req.Header.Get("Accept") != "application/json" || req.Header.Get("Content-Type") != "image/png" || !bytes.Equal(payload, input) {
				t.Fatal("changed upload request")
			}
			switch attempts {
			case 1:
				return xrpcResponse(401, next, nonceChallenge, ""), nil
			case 2:
				return xrpcResponse(401, next, tokenChallenge, ""), nil
			}
			return xrpcResponse(200, next, "", ref), nil
		}
		want := publicBlob + "?cid=" + cid + "&did=did%3Aweb%3Aalice.example.com"
		if attempts == 5 {
			want = spaceBlob + "?cid=" + cid + "&repo=did%3Aweb%3Aalice.example.com&space=" + url.QueryEscape(space)
		}
		if req.Method != "GET" || req.URL.String() != xrpcPDS+"/xrpc/"+want || len(input) != 0 ||
			req.Header.Get("Accept") != "*/*" || req.Header.Get("Accept-Encoding") != "identity" || req.Header.Get("Content-Type") != "" {
			t.Fatal("unexpected blob query")
		}
		resp := dpopResponse(200, next, io.NopCloser(bytes.NewReader(payload)))
		resp.Header.Set("Content-Type", "image/png")
		resp.ContentLength = limit
		return resp, nil
	}
	c, store, original := xrpcClient(t, transport)
	data, err := c.ProcedureBytes(ctx, "id", uploadBlob, "image/png", payload, limit)
	if err != nil || string(data) != ref || attempts != 3 || grants != 1 {
		t.Fatalf("upload failed after %d attempts and %d refreshes: %v", attempts, grants, err)
	}
	for _, tc := range []struct {
		nsid   string
		params url.Values
	}{
		{publicBlob, url.Values{"did": {did}, "cid": {cid}}},
		{spaceBlob, url.Values{"space": {space}, "repo": {did}, "cid": {cid}}},
	} {
		data, typ, err := c.QueryBytes(ctx, "id", tc.nsid, tc.params, limit)
		if err != nil || !bytes.Equal(data, payload) || typ != "image/png" {
			t.Fatalf("%s: %d bytes, %q, %v", tc.nsid, len(data), typ, err)
		}
	}
	got, err := store.Get(ctx, "id")
	if err != nil || got.RefreshToken != "sensitive-refresh" || attempts != 5 || grants != 1 {
		t.Fatalf("unexpected session or retry count: %v", err)
	}
	if nonce, _ := got.DPoPNonces().Get(xrpcPDS); nonce != "pds-5" {
		t.Error("lost download nonce")
	}
}

func TestBinaryXRPCResponseLimits(t *testing.T) {
	const limit = 4
	const forbidden = `{"error":"Forbidden"}`
	for _, tc := range []struct {
		name        string
		status      int
		contentType string
		length      int64
		body        string
		wantRead    int
		ok          bool
	}{
		{"unknown length", 200, "application/octet-stream; version=1", -1, "a\x00\xffb", 4, true},
		{"tab before parameter", 200, "image/png;\tversion=1", 4, "body", 4, true},
		{"empty blob", 200, "application/octet-stream", 0, "", 0, true},
		{"oversized declared length", 200, "image/png", 1 << 50, "body", 0, false},
		{"oversized stream", 200, "image/png", -1, strings.Repeat("x", 100), 5, false},
		{"underreported", 200, "image/png", 2, "body", 4, false},
		{"truncated", 200, "image/png", 4, "ab", 2, false},
		{"missing type", 200, "", 4, "body", 0, false},
		{"invalid type", 200, "image", 4, "body", 0, false},
		{"duplicate type", 200, "image/png", 4, "body", 0, false},
		{"encoded", 200, "image/png", 4, "body", 0, false},
		{"partial", 206, "image/png", 4, "body", 0, false},
		{"permission", 403, "application/json", -1, forbidden, len(forbidden), false},
		{"oversized error", 500, "text/html", -1, strings.Repeat("x", maxOAuthErrorSize+100), maxOAuthErrorSize + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &trackedMetadataBody{Reader: strings.NewReader(tc.body)}
			c, store, _ := xrpcClient(t, func(req *http.Request) (*http.Response, error) {
				defer req.Body.Close()
				resp := dpopResponse(tc.status, "new", body)
				resp.ContentLength = tc.length
				resp.Header.Set("Content-Type", tc.contentType)
				if tc.name == "duplicate type" {
					resp.Header.Add("Content-Type", "text/plain")
				}
				if tc.name == "encoded" {
					resp.Header.Set("Content-Encoding", "br")
				}
				return resp, nil
			})
			data, typ, err := c.QueryBytes(t.Context(), "id", spaceBlob, nil, limit)
			if tc.ok {
				if err != nil || string(data) != tc.body || typ != tc.contentType {
					t.Errorf("unexpected result %q, %q, %v", data, typ, err)
				}
			} else if err == nil || data != nil || typ != "" {
				t.Error("expected rejection without returning response data")
			}
			if tc.status >= 400 {
				var failure *XRPCError
				if !errors.As(err, &failure) || failure.StatusCode != tc.status || tc.status == 403 && failure.ErrorCode != "Forbidden" {
					t.Errorf("lost XRPC rejection: %v", err)
				}
			}
			if !body.closed || body.bytesRead != tc.wantRead {
				t.Errorf("closed %t, read %d, want %d", body.closed, body.bytesRead, tc.wantRead)
			}
			got, err := store.Get(t.Context(), "id")
			if err != nil {
				t.Fatal(err)
			}
			if nonce, _ := got.DPoPNonces().Get(xrpcPDS); nonce != "new" {
				t.Error("lost nonce")
			}
		})
	}
}

func TestBinaryXRPCDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var want time.Duration
		c, _, _ := xrpcClient(t, func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			deadline, ok := req.Context().Deadline()
			if !ok || time.Until(deadline) != want {
				t.Errorf("%s %s: deadline in %v, want %v", req.Method, req.URL.Path, time.Until(deadline), want)
			}
			resp := xrpcResponse(200, "next", "", "{}")
			resp.ContentLength = 2
			return resp, nil
		})
		for _, timeout := range []time.Duration{0, time.Second, time.Minute} {
			ctx := t.Context()
			want = 10 * time.Second
			if timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, timeout)
				defer cancel()
				want = timeout
			}
			if _, _, err := c.QueryBytes(ctx, "id", publicBlob, nil, 2); err != nil {
				t.Fatal(err)
			}
			if _, err := c.ProcedureBytes(ctx, "id", uploadBlob, "image/png", []byte{1}, 1); err != nil {
				t.Fatal(err)
			}
			want = min(want, 10*time.Second)
			if _, err := c.Query(ctx, "id", xrpcQuery, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Procedure(ctx, "id", xrpcProcedure, nil); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestBinaryUploadReply(t *testing.T) {
	for _, tc := range []struct {
		contentType, body string
		status, limit     int
	}{
		{"application/json", "{}{}", 200, maxXRPCResponseSize},
		{"text/plain", "{}", 200, maxXRPCResponseSize},
		{"application/json", "{}" + strings.Repeat(" ", maxXRPCResponseSize), 200, maxXRPCResponseSize},
		{"image/png", strings.Repeat("x", maxOAuthErrorSize+100), 413, maxOAuthErrorSize},
	} {
		body := &trackedMetadataBody{Reader: strings.NewReader(tc.body)}
		c, _, _ := xrpcClient(t, func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			resp := dpopResponse(tc.status, "next", body)
			resp.Header.Set("Content-Type", tc.contentType)
			return resp, nil
		})
		data, err := c.ProcedureBytes(t.Context(), "id", uploadBlob, "image/png", []byte{0xff}, 1)
		if err == nil || data != nil || !body.closed || body.bytesRead > tc.limit+1 {
			t.Errorf("expected bounded rejection for HTTP %d, read %d bytes", tc.status, body.bytesRead)
		}
	}
}

func TestBinaryXRPCRejectsRedirect(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, status := range []int{302, 307} {
		var calls int
		c, _, _ := xrpcClient(t, func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			calls++
			resp := xrpcResponse(status, "nonce", "", "")
			resp.Header.Set("Location", "https://other.example/private")
			return resp, nil
		})
		_, _, getErr := c.QueryBytes(ctx, "id", publicBlob, nil, 1)
		_, postErr := c.ProcedureBytes(ctx, "id", uploadBlob, "image/png", []byte{1}, 1)
		// With no GetBody, net/http can surface a 307 directly.
		rejected := func(err error) bool {
			var rejection *XRPCError
			return errors.Is(err, httpclient.ErrRedirect) || errors.As(err, &rejection) && rejection.StatusCode == status
		}
		if calls != 2 || !rejected(getErr) || !rejected(postErr) {
			t.Errorf("HTTP %d: %d calls, GET %v, POST %v", status, calls, getErr, postErr)
		}
	}
}

func TestBinaryXRPCSessionChange(t *testing.T) {
	for _, replace := range []bool{false, true} {
		ctx := t.Context()
		r, w := io.Pipe()
		c, store, original := xrpcClient(t, func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			resp := dpopResponse(200, "stale", r)
			resp.ContentLength = -1
			return resp, nil
		})
		want := storage.ErrSessionNotFound
		changeLogin := func() error { return store.Delete(ctx, "id") }
		if replace {
			want = storage.ErrSessionChanged
			replacement := xrpcSession(t, testDPoPKey(t))
			replacement.ClientSigningKeyID = original.ClientSigningKeyID
			changeLogin = func() error { return store.Save(ctx, "id", replacement) }
		}
		go func() {
			_, _ = w.Write([]byte("private"))
			_ = w.CloseWithError(changeLogin())
		}()
		data, typ, err := c.QueryBytes(ctx, "id", spaceBlob, nil, 10)
		if data != nil || typ != "" || !errors.Is(err, model.ErrReauthenticationRequired) || !errors.Is(err, want) {
			t.Errorf("accepted superseded response: %v", err)
		}
	}
}
