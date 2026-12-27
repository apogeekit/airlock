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
	provider                                string
	signupErr                               error
	handle, pendingID, callbackID, rawQuery string
	queryID, nsid, deletedID                string
	callbackErr, queryErr, getErr           error
	queryResult                             json.RawMessage
}

const authenticatedID = "fresh-authenticated-session"

func (f *fakeOAuth) StartAuthorization(_ context.Context, handle, id string) (string, error) {
	f.handle, f.pendingID = handle, id
	return "https://authorization.example/authorize", nil
}

func (f *fakeOAuth) StartSignup(_ context.Context, provider, id string) (string, error) {
	f.provider, f.pendingID = provider, id
	return "https://authorization.example/authorize", f.signupErr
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
	return f.queryResult, f.queryErr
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
	fake := &fakeOAuth{queryResult: json.RawMessage(`{"did":"did:web:alice.example.com","handle":"<alice>","accessJwt":"secret"}`)}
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
	browser := responseCookie(t, w, pendingCookie)
	w = testRequest(t, handler, "POST", "/login", url.Values{"handle": {"alice.bsky.social"}, "csrf": {csrf.Value}}, csrf, browser)
	pending := responseCookie(t, w, pendingCookie)
	if w.Code != http.StatusSeeOther || fake.handle != "alice.bsky.social" ||
		w.Header().Get("Location") != "https://authorization.example/authorize" ||
		pending.Value == "" || pending.Value != browser.Value || pending.Value != fake.pendingID {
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

func TestSignupForm(t *testing.T) {
	fake := &fakeOAuth{}
	handler := (&webApp{oauth: fake, metadata: http.NotFoundHandler()}).routes()
	home := testRequest(t, handler, "GET", "/", nil)
	csrf := responseCookie(t, home, csrfCookie)
	browser := responseCookie(t, home, pendingCookie)
	if !strings.Contains(home.Body.String(), `action="/signup"`) || !strings.Contains(home.Body.String(), `value="https://bsky.social"`) ||
		strings.Count(home.Body.String(), csrf.Value) != 2 {
		t.Fatal("signup and sign-in should share the form token")
	}
	form := url.Values{"csrf": {csrf.Value}, "provider": {" https://host.example "}}
	for _, tc := range []struct {
		name    string
		form    url.Values
		cookies []*http.Cookie
		status  int
	}{
		{"expired browser", form, []*http.Cookie{csrf}, http.StatusForbidden},
		{"signed in", form, []*http.Cookie{csrf, browser, {Name: sessionCookie, Value: authenticatedID}}, http.StatusSeeOther},
		{"no provider", url.Values{"csrf": {csrf.Value}}, []*http.Cookie{csrf, browser}, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := testRequest(t, handler, "POST", "/signup", tc.form, tc.cookies...)
			if w.Code != tc.status || fake.provider != "" || fake.handle != "" {
				t.Fatal("unexpected signup attempt")
			}
		})
	}
	fake.signupErr = errors.Join(airlock.ErrSignupUnsupported, errors.New("private"))
	w := testRequest(t, handler, "POST", "/signup", form, csrf, browser)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "another provider") ||
		strings.Contains(w.Body.String(), "private") || len(w.Result().Cookies()) != 0 {
		t.Fatal("unsupported signup should offer another provider and preserve pending logins")
	}
	fake.signupErr = nil
	w = testRequest(t, handler, "POST", "/signup", form, csrf, browser)
	if w.Code != http.StatusSeeOther || fake.provider != "https://host.example" || fake.handle != "" ||
		w.Header().Get("Location") != "https://authorization.example/authorize" || fake.pendingID != browser.Value ||
		responseCookie(t, w, pendingCookie).Value != browser.Value {
		t.Fatal("signup did not use the selected provider and existing browser")
	}
	raw := "state=s&code=c&iss=https%3A%2F%2Fauthorization.example"
	w = testRequest(t, handler, "GET", "/oauth/callback?"+raw, nil, browser)
	if w.Code != http.StatusSeeOther || fake.callbackID != browser.Value || fake.rawQuery != raw ||
		responseCookie(t, w, sessionCookie).Value != authenticatedID || responseCookie(t, w, pendingCookie).MaxAge >= 0 {
		t.Fatal("signup did not use the shared callback")
	}
}

func TestLoginTabsShareBrowserBinding(t *testing.T) {
	fake := &fakeOAuth{}
	handler := (&webApp{oauth: fake, metadata: http.NotFoundHandler()}).routes()
	home := testRequest(t, handler, "GET", "/", nil)
	csrf := responseCookie(t, home, csrfCookie)
	browser := responseCookie(t, home, pendingCookie)
	if browser.Value == "" || browser.Value == csrf.Value {
		t.Fatal("the login form needs an independent browser binding")
	}
	secondTab := testRequest(t, handler, "GET", "/", nil, csrf, browser)
	if !strings.Contains(secondTab.Body.String(), csrf.Value) {
		t.Fatal("opening another login form invalidated the first tab's form token")
	}
	for _, cookie := range secondTab.Result().Cookies() {
		if cookie.Name == pendingCookie && cookie.Value != browser.Value {
			t.Fatal("opening another login form replaced the browser binding")
		}
	}

	// Both tabs can submit before either redirect response reaches the browser.
	for _, handle := range []string{"alice.example.com", "bob.example.com"} {
		w := testRequest(t, handler, "POST", "/login", url.Values{
			"handle": {handle}, "csrf": {csrf.Value},
		}, csrf, browser)
		pending := responseCookie(t, w, pendingCookie)
		if w.Code != http.StatusSeeOther || fake.handle != handle || fake.pendingID != browser.Value ||
			pending.Value != browser.Value || pending.MaxAge != 600 {
			t.Fatal("login changed the browser binding or failed to renew its lifetime")
		}
	}

	const issuer = "&iss=https%3A%2F%2Fauthorization.example"
	fake.callbackErr = &airlock.AuthorizationError{Code: "access_denied"}
	denied := testRequest(t, handler, "GET", "/oauth/callback?state=a&error=access_denied"+issuer, nil, browser)
	if denied.Code != http.StatusBadRequest || fake.callbackID != browser.Value {
		t.Fatal("first callback did not use the shared browser binding")
	}
	for _, cookie := range denied.Result().Cookies() {
		if cookie.Name == pendingCookie || cookie.Name == sessionCookie {
			t.Fatal("denial affected another pending login or issued a session")
		}
	}

	fake.callbackErr = nil
	const raw = "state=b&code=ok" + issuer
	success := testRequest(t, handler, "GET", "/oauth/callback?"+raw, nil, browser)
	if success.Code != http.StatusSeeOther || fake.callbackID != browser.Value || fake.rawQuery != raw ||
		responseCookie(t, success, sessionCookie).Value != authenticatedID ||
		responseCookie(t, success, pendingCookie).MaxAge >= 0 {
		t.Fatal("second tab could not finish sign-in after the first tab was denied")
	}
}

func TestExpiredLoginFormRequiresNewBrowserBinding(t *testing.T) {
	fake := &fakeOAuth{}
	handler := (&webApp{oauth: fake, metadata: http.NotFoundHandler()}).routes()
	home := testRequest(t, handler, "GET", "/", nil)
	csrf := responseCookie(t, home, csrfCookie)
	// Both tabs still have the CSRF token after the pending cookie expires.
	for _, handle := range []string{"alice.example.com", "bob.example.com"} {
		w := testRequest(t, handler, "POST", "/login", url.Values{
			"handle": {handle}, "csrf": {csrf.Value},
		}, csrf)
		if w.Code != http.StatusForbidden || fake.handle != "" || len(w.Result().Cookies()) != 0 {
			t.Fatal("an expired form must not start a login or create a competing browser binding")
		}
	}

	// Opening a new form in another tab must not revive the old form.
	reloaded := testRequest(t, handler, "GET", "/", nil, csrf)
	browser := responseCookie(t, reloaded, pendingCookie)
	fresh := responseCookie(t, reloaded, csrfCookie)
	form := url.Values{"handle": {"alice.example.com"}, "csrf": {csrf.Value}}
	stale := testRequest(t, handler, "POST", "/login", form, fresh, browser)
	if stale.Code != http.StatusForbidden || fake.handle != "" {
		t.Fatal("an expired form started a login under the new browser binding")
	}
	form.Set("csrf", fresh.Value)
	valid := testRequest(t, handler, "POST", "/login", form, fresh, browser)
	if valid.Code != http.StatusSeeOther || fake.pendingID != browser.Value {
		t.Fatal("the new form could not start a login")
	}
}

func TestMeRejectsDifferentAccount(t *testing.T) {
	fake := &fakeOAuth{queryResult: json.RawMessage(`{"did":"did:plc:example","handle":"other.example.com","accessJwt":"secret"}`)}
	handler := (&webApp{oauth: fake, metadata: http.NotFoundHandler()}).routes()
	w := testRequest(t, handler, "GET", "/me", nil, &http.Cookie{Name: sessionCookie, Value: authenticatedID})
	if w.Code != http.StatusBadGateway || fake.queryID != authenticatedID || fake.deletedID != "" {
		t.Fatal("mismatched PDS response should fail without discarding the verified session")
	}
	for _, private := range []string{"did:plc:example", "other.example.com", "secret", "did:web:alice.example.com"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatal("mismatch response disclosed account data")
		}
	}
}

func TestMeSessionLookupFailure(t *testing.T) {
	fake := &fakeOAuth{getErr: &airlock.StorageError{Cause: errors.New("private database error")}}
	handler := (&webApp{oauth: fake, metadata: http.NotFoundHandler()}).routes()
	w := testRequest(t, handler, "GET", "/me", nil, &http.Cookie{Name: sessionCookie, Value: authenticatedID})
	if w.Code != http.StatusServiceUnavailable || fake.queryID != "" || fake.deletedID != "" || strings.Contains(w.Body.String(), "private") {
		t.Fatal("failed session lookup should stop before contacting the PDS and preserve the session")
	}
}

func TestRejectsInvalidFormsAndCredentials(t *testing.T) {
	fake := &fakeOAuth{callbackErr: errors.New("secret callback"), queryErr: airlock.ErrReauthenticationRequired}
	handler := (&webApp{oauth: fake, metadata: http.NotFoundHandler()}).routes()
	for _, path := range []string{"/login", "/signup", "/logout"} {
		w := testRequest(t, handler, "POST", path+"?csrf=abc", url.Values{"handle": {"alice.bsky.social"}}, &http.Cookie{Name: csrfCookie, Value: "abc"})
		if w.Code != http.StatusForbidden {
			t.Errorf("%s accepted CSRF token outside the form body", path)
		}
	}
	w := testRequest(t, handler, "GET", "/oauth/callback?code=secret", nil, &http.Cookie{Name: pendingCookie, Value: "pending"})
	if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "secret") || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("failed callback exposed details or created a session")
	}
	// Reauthentication can be required by either GetSession or Query.
	for _, tc := range []struct{ id, wantQueryID string }{
		{"expired", ""},
		{authenticatedID, authenticatedID},
	} {
		fake.queryID = ""
		w = testRequest(t, handler, "GET", "/me", nil, &http.Cookie{Name: sessionCookie, Value: tc.id})
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" ||
			responseCookie(t, w, sessionCookie).MaxAge >= 0 || fake.deletedID != tc.id {
			t.Fatal("reauthentication did not clear the expired session")
		}
		if fake.queryID != tc.wantQueryID {
			t.Fatal("only a verified session should reach the PDS")
		}
	}
}

func TestRejectsCrossOriginPosts(t *testing.T) {
	fake := &fakeOAuth{}
	handler := (&webApp{oauth: fake, metadata: http.NotFoundHandler()}).routes()
	home := testRequest(t, handler, "GET", "/", nil)
	csrf := responseCookie(t, home, csrfCookie)
	browser := responseCookie(t, home, pendingCookie)
	for _, tc := range []struct {
		path   string
		form   url.Values
		cookie *http.Cookie
	}{
		{"/login", url.Values{"handle": {"alice.example.com"}}, browser},
		{"/signup", url.Values{"provider": {"https://host.example"}}, browser},
		{"/logout", url.Values{}, &http.Cookie{Name: sessionCookie, Value: authenticatedID}},
	} {
		tc.form.Set("csrf", csrf.Value)
		post := func(site string) int {
			r := httptest.NewRequest("POST", "https://app.example"+tc.path, strings.NewReader(tc.form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Sec-Fetch-Site", site)
			r.AddCookie(csrf)
			r.AddCookie(tc.cookie)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			return w.Code
		}
		if got := post("same-origin"); got != http.StatusSeeOther {
			t.Errorf("%s same-origin POST returned %d, want 303", tc.path, got)
		}
		if got := post("cross-site"); got != http.StatusForbidden {
			t.Errorf("%s cross-site POST returned %d, want 403", tc.path, got)
		}
	}
}

func TestCallbackStorageFailure(t *testing.T) {
	fake := &fakeOAuth{callbackErr: &airlock.StorageError{Cause: errors.New("secret storage details")}}
	handler := (&webApp{oauth: fake, metadata: http.NotFoundHandler()}).routes()
	w := testRequest(t, handler, "GET", "/oauth/callback?code=secret", nil, &http.Cookie{Name: pendingCookie, Value: "pending"})
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "secret") {
		t.Fatal("callback did not report a generic persistence failure")
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == sessionCookie || cookie.Name == pendingCookie {
			t.Fatal("callback changed a login cookie after a persistence failure")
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
