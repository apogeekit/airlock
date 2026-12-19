package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/apogeekit/airlock"
)

type fakeOAuth struct {
	handle, pendingID, callbackID, rawQuery string
	queryID, nsid, deletedID                string
	callbackErr, queryErr, getErr           error
}

const authenticatedID = "fresh-authenticated-session"

func (f *fakeOAuth) StartAuthorization(_ context.Context, handle, id string) (string, error) {
	f.handle, f.pendingID = handle, id
	return "https://authorization.example/authorize", nil
}

func (f *fakeOAuth) CompleteAuthorization(_ context.Context, callback airlock.Callback) (*airlock.LoginResult, error) {
	f.callbackID, f.rawQuery = callback.BrowserID, callback.RawQuery
	return &airlock.LoginResult{SessionID: authenticatedID}, f.callbackErr
}

func (f *fakeOAuth) GetSession(_ context.Context, id string) (*airlock.Account, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	if id != authenticatedID {
		return nil, airlock.ErrReauthenticationRequired
	}
	return &airlock.Account{DID: "did:web:alice.example.com", Handle: "alice.example.com"}, nil
}

func (f *fakeOAuth) Query(_ context.Context, id, nsid string, _ url.Values) (json.RawMessage, error) {
	f.queryID, f.nsid = id, nsid
	return json.RawMessage(`{"did":"did:plc:example","handle":"<alice>","accessJwt":"secret"}`), f.queryErr
}

func (f *fakeOAuth) DeleteSession(_ context.Context, id string) error {
	f.deletedID = id
	return nil
}

func testRequest(t *testing.T, handler http.Handler, method, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, "https://app.example"+path, strings.NewReader(form.Encode()))
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func responseCookie(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == name {
			if !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" ||
				cookie.SameSite != http.SameSiteLaxMode {
				t.Fatalf("incorrect attributes for %s", name)
			}
			return cookie
		}
	}
	t.Fatalf("missing %s cookie", name)
	return nil
}

func TestSignInAccountAndLogout(t *testing.T) {
	fake := &fakeOAuth{}
	metadata := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"client_id":"https://app.example/oauth/client-metadata.json","scope":"atproto"}`))
	})
	handler := (&webApp{oauth: fake, metadata: metadata}).routes()
	w := testRequest(t, handler, "GET", "/oauth/client-metadata.json", nil)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" ||
		!strings.Contains(w.Body.String(), "https://app.example/oauth/client-metadata.json") {
		t.Fatalf("metadata handler was not mounted: %s", w.Body.String())
	}
	w = testRequest(t, handler, "GET", "/", nil)
	csrf := responseCookie(t, w, csrfCookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), csrf.Value) {
		t.Fatal("home page missing sign-in form")
	}
	w = testRequest(t, handler, "POST", "/login", url.Values{"handle": {"alice.bsky.social"}, "csrf": {csrf.Value}}, csrf)
	pending := responseCookie(t, w, pendingCookie)
	if w.Code != http.StatusSeeOther || fake.handle != "alice.bsky.social" ||
		w.Header().Get("Location") != "https://authorization.example/authorize" ||
		pending.Value == "" || pending.Value != fake.pendingID {
		t.Fatal("login did not establish a pending browser session")
	}
	raw := "state=s&code=c%2B&iss=https%3A%2F%2Fauthorization.example"
	w = testRequest(t, handler, "GET", "/oauth/callback?"+raw, nil, pending)
	auth := responseCookie(t, w, sessionCookie)
	csrf = responseCookie(t, w, csrfCookie)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" ||
		fake.callbackID != pending.Value || fake.rawQuery != raw ||
		auth.Value == "" || auth.Value == pending.Value || auth.Value != authenticatedID ||
		responseCookie(t, w, pendingCookie).MaxAge >= 0 {
		t.Fatal("callback did not save a fresh authenticated session")
	}
	w = testRequest(t, handler, "GET", "/", nil, auth, csrf)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `href="/me"`) || !strings.Contains(w.Body.String(), "alice.example.com") || fake.queryID != "" {
		t.Fatal("sign-in did not reach the home page independently of XRPC")
	}
	w = testRequest(t, handler, "GET", "/me", nil, auth)
	if w.Code != http.StatusOK || fake.queryID != auth.Value || fake.nsid != "com.atproto.server.getSession" ||
		!strings.Contains(w.Body.String(), "&lt;alice&gt;") || strings.Contains(w.Body.String(), "secret") {
		t.Fatal("account page did not safely render the authenticated XRPC response")
	}
	w = testRequest(t, handler, "POST", "/logout", url.Values{"csrf": {csrf.Value}}, auth, csrf)
	if w.Code != http.StatusSeeOther || fake.deletedID != auth.Value || responseCookie(t, w, sessionCookie).MaxAge >= 0 {
		t.Fatal("logout did not delete both copies of the session")
	}
}

func TestRejectsInvalidFormsAndCredentials(t *testing.T) {
	fake := &fakeOAuth{callbackErr: errors.New("secret callback"), queryErr: airlock.ErrReauthenticationRequired}
	handler := (&webApp{oauth: fake, metadata: http.NotFoundHandler()}).routes()
	for _, path := range []string{"/login", "/logout"} {
		w := testRequest(t, handler, "POST", path+"?csrf=abc", url.Values{"handle": {"alice.bsky.social"}}, &http.Cookie{Name: csrfCookie, Value: "abc"})
		if w.Code != http.StatusForbidden {
			t.Errorf("%s accepted CSRF token outside the form body", path)
		}
	}
	w := testRequest(t, handler, "GET", "/oauth/callback?code=secret", nil, &http.Cookie{Name: pendingCookie, Value: "pending"})
	if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "secret") || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("failed callback exposed details or created a session")
	}
	w = testRequest(t, handler, "GET", "/me", nil, &http.Cookie{Name: sessionCookie, Value: "expired"})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" ||
		responseCookie(t, w, sessionCookie).MaxAge >= 0 || fake.deletedID != "expired" {
		t.Fatal("reauthentication did not clear the expired session")
	}
}

func TestRejectsCrossOriginPosts(t *testing.T) {
	fake := &fakeOAuth{}
	handler := (&webApp{oauth: fake, metadata: http.NotFoundHandler()}).routes()
	for _, path := range []string{"/login", "/logout"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "https://app.example"+path, strings.NewReader("csrf=abc&handle=alice.example"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		r.AddCookie(&http.Cookie{Name: csrfCookie, Value: "abc"})
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s accepted a cross-origin request with a matching CSRF token", path)
		}
	}
}

func TestCallbackStorageFailure(t *testing.T) {
	fake := &fakeOAuth{callbackErr: &airlock.StorageError{Cause: errors.New("secret storage details")}}
	handler := (&webApp{oauth: fake, metadata: http.NotFoundHandler()}).routes()
	w := testRequest(t, handler, "GET", "/oauth/callback?code=secret", nil, &http.Cookie{Name: pendingCookie, Value: "pending"})
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "secret") ||
		responseCookie(t, w, pendingCookie).MaxAge >= 0 {
		t.Fatal("callback did not clear the pending cookie and report a generic persistence failure")
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == sessionCookie {
			t.Fatal("callback issued an authenticated cookie after a persistence failure")
		}
	}
}

func TestHomeChecksCookieBeforeShowingAnAccount(t *testing.T) {
	fake := &fakeOAuth{}
	handler := (&webApp{oauth: fake, metadata: http.NotFoundHandler()}).routes()
	cookie := &http.Cookie{Name: sessionCookie, Value: "old-login"}
	w := testRequest(t, handler, "GET", "/", nil, cookie)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `action="/login"`) || strings.Contains(w.Body.String(), "Signed in as") ||
		responseCookie(t, w, sessionCookie).MaxAge >= 0 {
		t.Fatal("stale cookie kept the user signed in")
	}
	fake.getErr = &airlock.StorageError{Cause: errors.New("private db error")}
	fake.deletedID = ""
	w = testRequest(t, handler, "GET", "/", nil, cookie)
	if w.Code != http.StatusServiceUnavailable || fake.deletedID != "" || strings.Contains(w.Body.String(), "private") {
		t.Fatal("storage failure exposed data or discarded session")
	}
}
