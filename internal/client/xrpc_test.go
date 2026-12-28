package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/apogeekit/airlock/internal/model"
	"github.com/apogeekit/airlock/storage"
)

const (
	xrpcPDS        = "https://pds.example"
	xrpcQuery      = "com.atproto.server.getSession"
	xrpcProcedure  = "com.atproto.repo.createRecord"
	nonceChallenge = `DPoP error="use_dpop_nonce"`
	tokenChallenge = `DPoP error="invalid_token"`
)

func xrpcSession(t *testing.T, key *ecdsa.PrivateKey) *model.Session {
	t.Helper()
	s := testRefreshSession(t, key)
	s.AuthorizationContext.Identity.PDS = xrpcPDS
	s.AccessTokenExpiresAt = time.Now().Add(time.Hour)
	return s
}

func xrpcClient(t *testing.T, transport roundTripFunc) (*Client, *storage.MemorySessionStore, *model.Session) {
	t.Helper()
	metadata, key := testClientCredentials(t)
	store := storage.NewMemorySessionStore()
	s := xrpcSession(t, key)
	if err := store.Save(t.Context(), "id", s); err != nil {
		t.Fatal(err)
	}
	c := sessionClient(t, transport, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))
	return c, store, s
}

func xrpcResponse(status int, nonce, challenge, body string) *http.Response {
	resp := dpopResponse(status, nonce, io.NopCloser(strings.NewReader(body)))
	if challenge != "" {
		resp.Header.Set("WWW-Authenticate", challenge)
	}
	return resp
}

func TestAuthenticatedXRPC(t *testing.T) {
	const (
		input  = "{ \n  \"text\" : \"hello & +\"\n}\n"
		result = `{"ok": true}`
	)
	type attempt struct {
		method, uri, auth, proof, contentType, body string
	}
	requests := make(chan attempt, 8)
	var count atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		if err != nil || req.Header.Get("Accept") != "application/json" {
			t.Errorf("unexpected request headers or body: %v", err)
		}
		requests <- attempt{req.Method, req.URL.RequestURI(), req.Header.Get("Authorization"),
			req.Header.Get("DPoP"), req.Header.Get("Content-Type"), string(body)}
		n := count.Add(1)
		w.Header().Set("DPoP-Nonce", fmt.Sprintf("pds-%d", n))
		if n == 2 {
			w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce", error_description="missing, or stale"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		io.WriteString(w, result)
	}))
	defer server.Close()
	ctx := t.Context()
	metadata, key := testClientCredentials(t)
	store := storage.NewMemorySessionStore()
	c := sessionClient(t, server.Client().Transport.RoundTrip, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))
	phone, laptop := xrpcSession(t, key), xrpcSession(t, key)
	for id, s := range map[string]*model.Session{"phone": phone, "laptop": laptop} {
		s.AuthorizationContext.Identity.PDS = server.URL + "/"
		if err := store.Save(ctx, id, s); err != nil {
			t.Fatal(err)
		}
	}

	check := func(data json.RawMessage, err error) {
		t.Helper()
		if err != nil || string(data) != result {
			t.Fatalf("unexpected XRPC result %q, %v", data, err)
		}
	}
	params := url.Values{"tags": {"a+b", "x&y"}, "actor": {"did:web:a.example"}, "q": {"a b#c"}}
	check(c.Query(ctx, "phone", "Com.Atproto.repo.listRecords", params))
	check(c.Procedure(ctx, "phone", xrpcProcedure, json.RawMessage(input)))
	check(c.Query(ctx, "phone", xrpcQuery, nil))
	check(c.Query(ctx, "laptop", xrpcQuery, nil))
	if got := len(requests); got != 5 {
		t.Fatalf("got %d attempts, want 5", got)
	}

	ids := make(map[string]bool)
	for i, want := range []struct {
		session                    *model.Session
		method, nsid, query, nonce string
	}{
		{phone, "GET", "com.atproto.repo.listRecords", "?actor=did%3Aweb%3Aa.example&q=a+b%23c&tags=a%2Bb&tags=x%26y", ""},
		{phone, "POST", xrpcProcedure, "", "pds-1"},
		{phone, "POST", xrpcProcedure, "", "pds-2"},
		{phone, "GET", xrpcQuery, "", "pds-3"},
		{laptop, "GET", xrpcQuery, "", ""},
	} {
		req := <-requests
		path := "/xrpc/" + want.nsid
		if req.method != want.method || req.uri != path+want.query || req.auth != "DPoP "+want.session.AccessToken {
			t.Errorf("attempt %d: wrong method, URI or authorization", i)
		}
		if want.method == "POST" {
			if req.contentType != "application/json" || req.body != input {
				t.Errorf("attempt %d: changed JSON body or content type", i)
			}
		} else if req.body != "" || req.contentType != "" {
			t.Error("GET carried a request body or content type")
		}
		claims := verifyDPoPProof(t, req.proof, &want.session.DPoPKey().PublicKey)
		digest := sha256.Sum256([]byte(want.session.AccessToken))
		if claims.HTTPMethod != want.method || claims.TargetURI != server.URL+path || claims.Nonce != want.nonce ||
			claims.AccessTokenHash != base64.RawURLEncoding.EncodeToString(digest[:]) || claims.JWTID == "" || ids[claims.JWTID] {
			t.Errorf("attempt %d: incorrect signature binding, nonce or reused proof", i)
		}
		ids[claims.JWTID] = true
	}
	for id, want := range map[string]string{"phone": "pds-4", "laptop": "pds-5"} {
		s, err := store.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if nonce, _ := s.DPoPNonces().Get(server.URL); nonce != want {
			t.Errorf("%s nonce = %q, want %q", id, nonce, want)
		}
		if nonce, _ := s.DPoPNonces().Get(tokenEndpoint); nonce != "from-login" {
			t.Errorf("%s lost the authorization server nonce", id)
		}
	}
}

func TestXRPCRejectsUnsafeRequests(t *testing.T) {
	ctx := t.Context()
	reject := func(*http.Request) (*http.Response, error) {
		t.Error("attempted HTTP request for invalid input")
		return nil, io.ErrUnexpectedEOF
	}
	c, store, s := xrpcClient(t, reject)
	for _, id := range []string{"", "getSession", "https://other.example", "//other.example/x", "com.foo.get/../etc",
		"com.foo.get?host=elsewhere", "com.foo.get#foo", "com.foo.%2F", "com.foo.get\n"} {
		data, err := c.Query(ctx, "id", id, nil)
		var failure *XRPCError
		if data != nil || !errors.As(err, &failure) || failure.StatusCode != 0 || failure.ErrorCode != "InvalidRequest" {
			t.Errorf("invalid NSID %q: %v", id, err)
		}
	}
	for _, input := range []string{"", "{", "{} {}", "\"\xff\""} {
		data, err := c.Procedure(ctx, "id", xrpcProcedure, json.RawMessage(input))
		var failure *XRPCError
		if data != nil || !errors.As(err, &failure) || failure.StatusCode != 0 {
			t.Errorf("invalid JSON procedure input: %v", err)
		}
	}
	for _, pds := range []string{"", "http://insecure.example", "https://foo@bar.example", "https://pds.example/x", "https://pds.example?x"} {
		s.AuthorizationContext.Identity.PDS = pds
		if err := store.Save(ctx, "id", s); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Query(ctx, "id", xrpcQuery, nil); err == nil {
			t.Errorf("accepted invalid PDS %q", pds)
		}
	}
	metadata, key := testClientCredentials(t)
	basic := struct{ storage.SessionStore }{store}
	if err := store.Save(ctx, "id", xrpcSession(t, key)); err != nil {
		t.Fatal(err)
	}
	c = sessionClient(t, reject, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(basic))
	if _, err := c.Query(ctx, "id", xrpcQuery, nil); err == nil {
		t.Fatal("issued request without support for atomic nonce updates")
	}
}

func TestXRPCRefreshAndRetry(t *testing.T) {
	for _, tc := range []struct {
		name       string
		expired    bool
		challenges []string
		wantCode   string
	}{
		{"expired before request", true, nil, ""},
		{"rejected before expiry", false, []string{tokenChallenge}, ""},
		{"nonce then token", false, []string{nonceChallenge, tokenChallenge}, ""},
		{"token then nonce", false, []string{tokenChallenge, nonceChallenge}, ""},
		{"repeated token", false, []string{tokenChallenge, tokenChallenge}, "invalid_token"},
		{"nonce budget spans refresh", false, []string{nonceChallenge, tokenChallenge, nonceChallenge}, "use_dpop_nonce"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			metadata, key := testClientCredentials(t)
			s := xrpcSession(t, key)
			if tc.expired {
				s.AccessTokenExpiresAt = time.Now().Add(-time.Second)
			}
			store := storage.NewMemorySessionStore()
			if err := store.Save(ctx, "id", s); err != nil {
				t.Fatal(err)
			}
			var grants atomic.Int32
			attempts := 0
			const body = `{"record":{"text": "hello"}}`
			transport := func(req *http.Request) (*http.Response, error) {
				defer req.Body.Close()
				proof := verifyDPoPProof(t, req.Header.Get("DPoP"), &s.DPoPKey().PublicKey)
				if req.URL.String() == tokenEndpoint {
					if grants.Add(1) != 1 || req.PostFormValue("refresh_token") != s.RefreshToken ||
						proof.Nonce != "from-login" || proof.AccessTokenHash != "" || req.Header.Get("Authorization") != "" {
						t.Error("unexpected refresh, nonce or authorization")
					}
					return xrpcResponse(200, "after-refresh", "", tokenResponseJSON), nil
				}
				attempts++
				wantToken := s.AccessToken
				if grants.Load() > 0 {
					wantToken = "sensitive-access"
				}
				wantNonce := ""
				if attempts > 1 {
					wantNonce = fmt.Sprintf("pds-%d", attempts-1)
				}
				digest := sha256.Sum256([]byte(wantToken))
				input, err := io.ReadAll(req.Body)
				if err != nil || string(input) != body || req.GetBody != nil || req.Method != "POST" ||
					req.URL.String() != xrpcPDS+"/xrpc/"+xrpcProcedure || proof.Nonce != wantNonce ||
					req.Header.Get("Authorization") != "DPoP "+wantToken || proof.AccessTokenHash != base64.RawURLEncoding.EncodeToString(digest[:]) {
					t.Errorf("attempt %d did not preserve request or bind the current credentials", attempts)
				}
				if attempts <= len(tc.challenges) {
					return xrpcResponse(401, fmt.Sprintf("pds-%d", attempts), tc.challenges[attempts-1], ""), nil
				}
				if grants.Load() == 0 {
					t.Error("sent procedure before refreshing")
				}
				return xrpcResponse(200, "final", "", `{"created":true}`), nil
			}
			c := sessionClient(t, transport, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))
			data, err := c.Procedure(ctx, "id", xrpcProcedure, json.RawMessage(body))
			wantAttempts := len(tc.challenges)
			if tc.wantCode == "" {
				wantAttempts++
				if err != nil || string(data) != `{"created":true}` {
					t.Errorf("unexpected result %q, %v", data, err)
				}
			} else {
				var failure *XRPCError
				if data != nil || !errors.As(err, &failure) || failure.StatusCode != 401 || failure.ErrorCode != tc.wantCode {
					t.Errorf("expected terminal %q, got %v", tc.wantCode, err)
				}
			}
			if attempts != wantAttempts || grants.Load() != 1 {
				t.Fatalf("got %d PDS requests and %d refreshes", attempts, grants.Load())
			}
			got, err := store.Get(ctx, "id")
			if err != nil || got.RefreshToken != "sensitive-refresh" {
				t.Fatalf("lost rotation: %v", err)
			}
			if nonce, _ := got.DPoPNonces().Get(tokenEndpoint); nonce != "after-refresh" {
				t.Error("lost refreshed authorization nonce")
			}
		})
	}
}

func TestXRPCConcurrentInvalidToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const callers = 32
		ctx := t.Context()
		metadata, key := testClientCredentials(t)
		store := storage.NewMemorySessionStore()
		s := xrpcSession(t, key)
		s.AccessTokenExpiresAt = time.Time{} // No clock-based refresh.
		if err := store.Save(ctx, "id", s); err != nil {
			t.Fatal(err)
		}
		var old, grants, fresh atomic.Int32
		reject, rotate, late := make(chan struct{}), make(chan struct{}), make(chan struct{})
		transport := func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == tokenEndpoint {
				defer req.Body.Close()
				if grants.Add(1) != 1 || req.PostFormValue("refresh_token") != s.RefreshToken {
					return nil, errors.New("attempt to rotate a spent token")
				}
				<-rotate
				return xrpcResponse(200, "rotated", "", tokenResponseJSON), nil
			}
			switch req.Header.Get("Authorization") {
			case "DPoP " + s.AccessToken:
				if old.Add(1) == callers {
					<-late // This 401 arrives after the others have committed.
				} else {
					<-reject
				}
				return xrpcResponse(401, "challenge", tokenChallenge, ""), nil
			case "DPoP sensitive-access":
				fresh.Add(1)
				return xrpcResponse(200, "latest", "", "{}"), nil
			}
			return nil, errors.New("wrong credentials")
		}
		options := []ClientOption{WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store)}
		clients := []*Client{sessionClient(t, transport, options...), sessionClient(t, transport, options...)}
		results := make(chan error, callers)
		for i := range callers {
			go func() {
				_, err := clients[i%2].Query(ctx, "id", xrpcQuery, nil)
				results <- err
			}()
		}
		synctest.Wait()
		close(reject)
		synctest.Wait()
		if old.Load() != callers || grants.Load() != 1 || len(results) != 0 {
			t.Errorf("old calls %d, refreshes %d, early replies %d", old.Load(), grants.Load(), len(results))
		}
		close(rotate)
		synctest.Wait()
		close(late)
		for range callers {
			if err := <-results; err != nil {
				t.Error(err)
			}
		}
		if grants.Load() != 1 || fresh.Load() != callers {
			t.Errorf("got %d refreshes and %d retries", grants.Load(), fresh.Load())
		}
	})
}

func TestXRPCProcedureNeverRetriesAmbiguousFailure(t *testing.T) {
	t.Run("JSON", func(t *testing.T) {
		testAmbiguousProcedure(t, func(c *Client) (json.RawMessage, error) {
			return c.Procedure(t.Context(), "id", xrpcProcedure, json.RawMessage("{}"))
		})
	})
	t.Run("bytes", func(t *testing.T) {
		testAmbiguousProcedure(t, func(c *Client) (json.RawMessage, error) {
			return c.ProcedureBytes(t.Context(), "id", uploadBlob, "image/png", []byte{0xff}, 1)
		})
	})
}

func testAmbiguousProcedure(t *testing.T, call func(*Client) (json.RawMessage, error)) {
	for _, tc := range []struct {
		name                   string
		status                 int
		nonce, challenge, body string
		wantAttempts           int
	}{
		{"timeout", 0, "", "", "", 1},
		{"lost response body", 200, "ok", "", "", 1},
		{"gateway timeout", 504, "ok", "", "", 1},
		{"no nonce", 200, "", "", "{}", 1},
		{"invalid nonce", 401, "bad nonce", nonceChallenge, "", 1},
		{"missing nonce", 401, "", tokenChallenge, "", 1},
		{"duplicate nonce", 401, "nonce", nonceChallenge, "", 1},
		{"authorization server error", 400, "ok", "", dpopChallenge, 1},
		{"JSON alone", 401, "ok", "", `{"error":"invalid_token"}`, 1},
		{"wrong scheme", 401, "ok", `Bearer error="invalid_token"`, "", 1},
		{"wrong status", 403, "ok", tokenChallenge, "", 1},
		{"ambiguous", 401, "ok", `DPoP error="use_dpop_nonce", error="invalid_token"`, "", 1},
		{"repeated nonce challenge", 401, "ok", nonceChallenge, "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempts := 0
			var last *trackedMetadataBody
			c, _, _ := xrpcClient(t, func(req *http.Request) (*http.Response, error) {
				defer req.Body.Close()
				attempts++
				if attempts > tc.wantAttempts || req.GetBody != nil || req.URL.Host != "pds.example" {
					t.Error("unexpected replay or token exchange")
					return nil, io.ErrUnexpectedEOF
				}
				if last != nil && !last.closed {
					t.Error("challenge body left open across retry")
				}
				if tc.status == 0 {
					return nil, context.DeadlineExceeded
				}
				last = &trackedMetadataBody{Reader: strings.NewReader(tc.body)}
				if tc.name == "lost response body" {
					last.Reader = &failingBody{}
				}
				resp := dpopResponse(tc.status, tc.nonce, last)
				resp.Header.Set("WWW-Authenticate", tc.challenge)
				if tc.name == "duplicate nonce" {
					resp.Header.Add("DPoP-Nonce", "other")
				}
				return resp, nil
			})
			data, err := call(c)
			if err == nil || data != nil || attempts != tc.wantAttempts || last != nil && !last.closed {
				t.Fatalf("got %q, %v in %d attempts", data, err, attempts)
			}
			if tc.status == 0 && !errors.Is(err, context.DeadlineExceeded) {
				t.Error("lost the timeout cause")
			}
			if tc.status >= 400 {
				var failure *XRPCError
				if !errors.As(err, &failure) || failure.StatusCode != tc.status {
					t.Errorf("lost XRPC status: %v", err)
				}
			}
		})
	}
}

func TestXRPCInFlightSessionChange(t *testing.T) {
	t.Run("query", func(t *testing.T) {
		testInFlightSessionChange(t, func(c *Client) ([]byte, error) {
			return c.Query(t.Context(), "id", xrpcQuery, nil)
		})
	})
	t.Run("upload", func(t *testing.T) {
		testInFlightSessionChange(t, func(c *Client) ([]byte, error) {
			return c.ProcedureBytes(t.Context(), "id", uploadBlob, "image/png", []byte{0xff}, 1)
		})
	})
	t.Run("download", func(t *testing.T) {
		testInFlightSessionChange(t, func(c *Client) ([]byte, error) {
			data, typ, err := c.QueryBytes(t.Context(), "id", spaceBlob, nil, 10)
			if typ != "" {
				t.Error("returned a media type from the superseded login")
			}
			return data, err
		})
	})
}

type xrpcReadFunc func([]byte) (int, error)

func (f xrpcReadFunc) Read(p []byte) (int, error) { return f(p) }

func testInFlightSessionChange(t *testing.T, call func(*Client) ([]byte, error)) {
	for _, tc := range []struct {
		name       string
		replace    bool
		status     int
		challenge  string
		duringRead bool
	}{
		{"logout before success", false, 200, "", false},
		{"logout during nonce challenge", false, 401, nonceChallenge, false},
		{"new login before invalid token", true, 401, tokenChallenge, false},
		{"new login before success", true, 200, "", false},
		{"logout during read", false, 200, "", true},
		{"new login during read", true, 200, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			started, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			body := &trackedMetadataBody{Reader: strings.NewReader("{}")}
			pause := func() {
				close(started)
				<-release
			}
			if tc.duringRead {
				// Signal after the payload arrives, before the final EOF.
				body.Reader = io.MultiReader(body.Reader, xrpcReadFunc(func([]byte) (int, error) {
					pause()
					return 0, io.EOF
				}))
			}
			c, store, original := xrpcClient(t, func(req *http.Request) (*http.Response, error) {
				defer req.Body.Close()
				if calls.Add(1) > 1 {
					return nil, errors.New("retried after session changed")
				}
				if !tc.duringRead {
					pause()
				}
				resp := dpopResponse(tc.status, "stale", body)
				resp.ContentLength = -1
				resp.Header.Set("WWW-Authenticate", tc.challenge)
				return resp, nil
			})
			done := make(chan error, 1)
			go func() {
				data, err := call(c)
				if data != nil {
					t.Error("returned a result from the superseded login")
				}
				done <- err
			}()
			select {
			case <-started:
			case err := <-done:
				t.Fatalf("did not send XRPC request: %v", err)
			}
			want := storage.ErrSessionNotFound
			var replacement *model.Session
			if tc.replace {
				replacement = xrpcSession(t, testDPoPKey(t))
				replacement.ClientSigningKeyID = original.ClientSigningKeyID
				replacement.AccessToken = "replacement"
				if err := store.Save(ctx, "id", replacement); err != nil {
					t.Fatal(err)
				}
				want = storage.ErrSessionChanged
			} else if err := c.DeleteSession(ctx, "id"); err != nil {
				t.Fatal(err)
			}
			close(release)
			if err := <-done; !errors.Is(err, want) || !errors.Is(err, model.ErrReauthenticationRequired) || calls.Load() != 1 || !body.closed {
				t.Errorf("expected one closed response and %v, got %v", want, err)
			}
			got, err := store.Get(ctx, "id")
			if tc.replace {
				if err != nil || !replacement.SameLogin(got) || got.AccessToken != "replacement" {
					t.Fatalf("lost replacement login: %v", err)
				}
				if nonce, _ := got.DPoPNonces().Get(xrpcPDS); nonce != "" {
					t.Error("stale request updated the replacement login")
				}
			} else if got != nil || !errors.Is(err, storage.ErrSessionNotFound) {
				t.Error("request undid logout")
			}
		})
	}
}

func TestXRPCErrorsAndResponseLimits(t *testing.T) {
	atLimit := "{}" + strings.Repeat(" ", maxXRPCResponseSize-2)
	for _, tc := range []struct {
		name                  string
		status                int
		contentType, body     string
		wantCode, wantMessage string
		success               bool
	}{
		{"at limit", 200, "application/json", atLimit, "", "", true},
		{"too large", 200, "application/json", atLimit + "  ", "", "", false},
		{"invalid JSON", 200, "application/json", "{}{}", "", "", false},
		{"invalid UTF-8", 200, "application/json", "\"\xff\"", "", "", false},
		{"wrong media type", 200, "text/plain", "{}", "", "", false},
		{"invalid input", 400, "application/json", `{"error":"InvalidRequest","message":"sensitive detail"}`, "InvalidRequest", "sensitive detail", false},
		{"permission", 403, "application/json", `{"error":"Forbidden","message":"sensitive scope"}`, "Forbidden", "sensitive scope", false},
		{"invalid error body", 502, "text/html", "<html>sensitive</html>", "", "", false},
		{"duplicate code", 400, "application/json", `{"error":"a","error":"b"}`, "", "", false},
		{"oversized error", 400, "application/json", `{"error":"InvalidRequest"}` + strings.Repeat(" ", maxOAuthErrorSize), "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &trackedMetadataBody{Reader: strings.NewReader(tc.body)}
			c, store, _ := xrpcClient(t, func(*http.Request) (*http.Response, error) {
				resp := dpopResponse(tc.status, "received", body)
				resp.Header.Set("Content-Type", tc.contentType)
				resp.ContentLength = -1
				return resp, nil
			})
			data, err := c.Query(t.Context(), "id", xrpcQuery, nil)
			if tc.success {
				if err != nil || string(data) != tc.body {
					t.Errorf("response at exact limit rejected: %v", err)
				}
			} else if data != nil || err == nil || strings.Contains(err.Error(), "sensitive") {
				t.Error("expected no data and a redacted error")
			}
			limit := maxXRPCResponseSize
			if tc.status >= 400 {
				limit = maxOAuthErrorSize
				var failure *model.XRPCError
				if !errors.As(err, &failure) || failure.StatusCode != tc.status ||
					failure.ErrorCode != tc.wantCode || failure.Message != tc.wantMessage {
					t.Errorf("lost typed error details: %v", err)
				}
			}
			if !body.closed || body.bytesRead > limit+1 {
				t.Errorf("body closed %t, read %d bytes", body.closed, body.bytesRead)
			}
			got, err := store.Get(t.Context(), "id")
			if err != nil {
				t.Fatal(err)
			}
			if nonce, _ := got.DPoPNonces().Get(xrpcPDS); nonce != "received" {
				t.Error("lost response nonce")
			}
		})
	}
}

func TestXRPCQueryDoesNotReplayProofOnConnectionLoss(t *testing.T) {
	t.Run("JSON", func(t *testing.T) {
		testQueryConnectionLoss(t, func(c *Client) error {
			_, err := c.Query(t.Context(), "id", xrpcQuery, nil)
			return err
		})
	})
	t.Run("bytes", func(t *testing.T) {
		testQueryConnectionLoss(t, func(c *Client) error {
			_, _, err := c.QueryBytes(t.Context(), "id", "com.example.read", nil, 2)
			return err
		})
	})
}

func testQueryConnectionLoss(t *testing.T, call func(*Client) error) {
	peers := make(chan string, 3)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		peers <- req.RemoteAddr
		if len(peers) == 2 {
			panic(http.ErrAbortHandler) // Close the reused connection after receiving the query.
		}
		w.Header().Set("DPoP-Nonce", "nonce")
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	}))
	defer server.Close()
	ctx := t.Context()
	c, store, s := xrpcClient(t, server.Client().Transport.RoundTrip)
	s.AuthorizationContext.Identity.PDS = server.URL
	if err := store.Save(ctx, "id", s); err != nil {
		t.Fatal(err)
	}
	if err := call(c); err != nil {
		t.Fatal(err)
	}
	if err := call(c); err == nil || len(peers) != 2 {
		t.Fatalf("connection loss returned %v after %d total requests, want error and two requests", err, len(peers))
	}
	if <-peers != <-peers {
		t.Fatal("test did not exercise a reused connection")
	}
}

func TestXRPCEmptyProcedure(t *testing.T) {
	c, _, _ := xrpcClient(t, func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()
		data, err := io.ReadAll(req.Body)
		if req.Method != http.MethodPost || err != nil || len(data) != 0 || req.GetBody != nil || req.Header.Get("Content-Type") != "" {
			t.Error("unexpected payload for procedure with no input")
		}
		resp := dpopResponse(http.StatusNoContent, "latest", http.NoBody)
		resp.Header.Del("Content-Type")
		return resp, nil
	})
	if got, err := c.Procedure(t.Context(), "id", "com.example.ping", nil); err != nil || got != nil {
		t.Fatalf("empty procedure returned %q, %v", got, err)
	}
}

func TestXRPCNonceSurvivesFailedRetry(t *testing.T) {
	var calls int
	c, store, _ := xrpcClient(t, func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()
		calls++
		if calls == 1 {
			return xrpcResponse(401, "challenge", nonceChallenge, ""), nil
		}
		return nil, context.DeadlineExceeded
	})
	if _, err := c.Procedure(t.Context(), "id", xrpcProcedure, json.RawMessage("{}")); !errors.Is(err, context.DeadlineExceeded) || calls != 2 {
		t.Fatalf("got %v after %d attempts", err, calls)
	}
	s, err := store.Get(t.Context(), "id")
	if err != nil {
		t.Fatal(err)
	}
	if nonce, _ := s.DPoPNonces().Get(xrpcPDS); nonce != "challenge" {
		t.Error("lost valid nonce on timeout")
	}
}

func TestXRPCNonceSurvivesBodyTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		c, store, _ := xrpcClient(t, func(req *http.Request) (*http.Response, error) {
			defer req.Body.Close()
			body := io.NopCloser(xrpcReadFunc(func([]byte) (int, error) {
				<-req.Context().Done()
				return 0, req.Context().Err()
			}))
			return dpopResponse(200, "rotated", body), nil
		})
		if data, err := c.Query(ctx, "id", xrpcQuery, nil); data != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected a timeout without data, got %q, %v", data, err)
		}
		s, err := store.Get(t.Context(), "id")
		if err != nil {
			t.Fatal(err)
		}
		if nonce, _ := s.DPoPNonces().Get(xrpcPDS); nonce != "rotated" {
			t.Error("lost the nonce received before the body timed out")
		}
	})
}

type failingPDSNonceStore struct {
	storage.MemorySessionStore
	cause error
}

func (s *failingPDSNonceStore) UpdatePDSNonce(context.Context, string, *model.Session, string) error {
	return s.cause
}

func TestXRPCNonceStorageFailureStopsRetry(t *testing.T) {
	metadata, key := testClientCredentials(t)
	store := &failingPDSNonceStore{cause: errors.New("sensitive-backend-error")}
	if err := store.Save(t.Context(), "id", xrpcSession(t, key)); err != nil {
		t.Fatal(err)
	}
	var calls int
	c := sessionClient(t, func(req *http.Request) (*http.Response, error) {
		calls++
		return xrpcResponse(401, "challenge", nonceChallenge, ""), nil
	}, WithAuthorization(metadata, key, storage.NewMemoryTransactionStore()), WithSessionStore(store))
	got, err := c.Query(t.Context(), "id", xrpcQuery, nil)
	var failure *model.StorageError
	if got != nil || !errors.As(err, &failure) || !errors.Is(err, store.cause) || strings.Contains(err.Error(), "sensitive") || calls != 1 {
		t.Error("expected a redacted storage error and no replay")
	}
}
