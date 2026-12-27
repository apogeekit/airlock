package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/apogeekit/airlock"
)

const (
	csrfCookie    = "__Host-airlock-csrf"
	pendingCookie = "__Host-airlock-pending"
	sessionCookie = "__Host-airlock-session"
	pendingMaxAge = int(10 * time.Minute / time.Second)
)

type oauthClient interface {
	StartAuthorization(context.Context, string, string) (string, error)
	StartSignup(context.Context, string, string) (string, error)
	CompleteAuthorization(context.Context, airlock.Callback) (*airlock.LoginResult, error)
	GetSession(context.Context, string) (*airlock.Account, error)
	Query(context.Context, string, string, url.Values) (json.RawMessage, error)
	DeleteSession(context.Context, string) error
}

type webApp struct {
	oauth    oauthClient
	metadata http.Handler
}

var pages = template.Must(template.New("pages").Parse(`
{{define "home"}}<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Airlock · AT Protocol</title>
<h1>AT Protocol account</h1>
{{with .Account}}
<p>Signed in as <strong>{{.Handle}}</strong></p>
<p><a href="/me">View your account</a></p>
<form method="post" action="/logout">
<input type="hidden" name="csrf" value="{{$.CSRF}}">
<button>Sign out</button>
</form>
{{else}}
<h2>Sign in</h2>
<form method="post" action="/login">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Handle <input name="handle" placeholder="alice.bsky.social" required maxlength="253"></label>
<button>Sign in</button>
</form>
<h2>Create an account</h2>
<p>Choose a hosting provider or enter its HTTPS address. You’ll finish signup on the provider’s site.</p>
<form method="post" action="/signup">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Hosting provider <input type="url" name="provider" list="providers" value="https://bsky.social" required maxlength="512"></label>
<datalist id="providers"><option value="https://bsky.social">Bluesky</option></datalist>
<button>Sign up</button>
</form>
{{end}}
</html>{{end}}
{{define "account"}}<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Your account</title>
<h1>Your account</h1>
<dl><dt>Handle</dt><dd>{{.Handle}}</dd><dt>DID</dt><dd>{{.DID}}</dd></dl>
<p><a href="/">Home</a></p>
</html>{{end}}
`))

func (a *webApp) routes() http.Handler {
	mux := http.NewServeMux()
	originProtection := http.NewCrossOriginProtection()
	mux.HandleFunc("GET /{$}", a.home)
	mux.Handle("GET /oauth/client-metadata.json", a.metadata)
	start := originProtection.Handler(http.HandlerFunc(a.start))
	mux.Handle("POST /login", start)
	mux.Handle("POST /signup", start)
	mux.HandleFunc("GET /oauth/callback", a.callback)
	mux.HandleFunc("GET /me", a.me)
	mux.Handle("POST /logout", originProtection.Handler(http.HandlerFunc(a.logout)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		mux.ServeHTTP(w, r)
	})
}

func cookieValue(r *http.Request, name string) string {
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func setCookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: age,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// currentAccount returns a nil account for a signed-out browser. A false
// second result means the handler has already sent an error response.
func (a *webApp) currentAccount(w http.ResponseWriter, r *http.Request, id string) (*airlock.Account, bool) {
	if id == "" {
		return nil, true
	}
	account, err := a.oauth.GetSession(r.Context(), id)
	if needsLogin(err) {
		return nil, a.clearSession(w, r, id)
	}
	if err != nil {
		http.Error(w, "Session unavailable. Try again later.", http.StatusServiceUnavailable)
		return nil, false
	}
	return account, true
}

func (a *webApp) home(w http.ResponseWriter, r *http.Request) {
	account, ok := a.currentAccount(w, r, cookieValue(r, sessionCookie))
	if !ok {
		return
	}
	// Bind the browser before tabs can submit overlapping login requests.
	newBinding := account == nil && cookieValue(r, pendingCookie) == ""
	if newBinding {
		setCookie(w, pendingCookie, rand.Text(), pendingMaxAge)
	}
	// Forms from an expired binding must stay invalid when another tab reloads.
	token := cookieValue(r, csrfCookie)
	if newBinding || token == "" {
		token = rand.Text()
		setCookie(w, csrfCookie, token, 0)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = pages.ExecuteTemplate(w, "home", struct {
		CSRF    string
		Account *airlock.Account
	}{token, account})
}

func checkForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form.", http.StatusBadRequest)
		return false
	}
	token := cookieValue(r, csrfCookie)
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(r.PostForm.Get("csrf"))) != 1 {
		http.Error(w, "Form expired. Open the home page and try again.", http.StatusForbidden)
		return false
	}
	return true
}

func (a *webApp) start(w http.ResponseWriter, r *http.Request) {
	if !checkForm(w, r) {
		return
	}
	if cookieValue(r, sessionCookie) != "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	id := cookieValue(r, pendingCookie)
	if id == "" {
		// Only the login page establishes the binding, so stale tabs cannot race to replace it.
		http.Error(w, "Form expired. Open the home page and try again.", http.StatusForbidden)
		return
	}
	var redirect string
	var err error
	if r.URL.Path == "/signup" {
		provider := strings.TrimSpace(r.PostForm.Get("provider"))
		if provider == "" || len(provider) > 512 {
			http.Error(w, "Enter a hosting provider’s HTTPS address.", http.StatusBadRequest)
			return
		}
		redirect, err = a.oauth.StartSignup(r.Context(), provider, id)
		if errors.Is(err, airlock.ErrSignupUnsupported) {
			http.Error(w, "This provider does not offer OAuth signup. Choose another provider or sign in with a handle.", http.StatusBadRequest)
			return
		}
		if err != nil {
			http.Error(w, "Could not start signup. Check the provider address and try again.", http.StatusBadRequest)
			return
		}
	} else {
		handle := strings.TrimSpace(r.PostForm.Get("handle"))
		if handle == "" || len(handle) > 253 {
			http.Error(w, "Enter a valid handle.", http.StatusBadRequest)
			return
		}
		redirect, err = a.oauth.StartAuthorization(r.Context(), handle, id)
		if err != nil {
			http.Error(w, "Could not start sign-in. Check the handle and try again.", http.StatusBadRequest)
			return
		}
	}
	// Renew the binding for the newest attempt. Each OAuth state expires independently.
	setCookie(w, pendingCookie, id, pendingMaxAge)
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

func (a *webApp) callback(w http.ResponseWriter, r *http.Request) {
	id := cookieValue(r, pendingCookie)
	if id == "" || cookieValue(r, sessionCookie) != "" {
		http.Error(w, "Start a new sign-in from the home page.", http.StatusBadRequest)
		return
	}
	login, err := a.oauth.CompleteAuthorization(r.Context(), airlock.Callback{
		BrowserID: id,
		RawQuery:  r.URL.RawQuery,
	})
	// A failed callback must leave other tabs' pending logins usable.
	var storageErr *airlock.StorageError
	if errors.As(err, &storageErr) {
		http.Error(w, "Could not save your session. Start again from the home page.", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		http.Error(w, "Could not complete sign-in. Start again from the home page.", http.StatusBadRequest)
		return
	}
	setCookie(w, pendingCookie, "", -1)
	setCookie(w, sessionCookie, login.SessionID, 0)
	setCookie(w, csrfCookie, rand.Text(), 0)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *webApp) me(w http.ResponseWriter, r *http.Request) {
	id := cookieValue(r, sessionCookie)
	verified, ok := a.currentAccount(w, r, id)
	if !ok {
		return
	}
	if verified == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	result, err := a.oauth.Query(r.Context(), id, "com.atproto.server.getSession", nil)
	if needsLogin(err) {
		if a.clearSession(w, r, id) {
			http.Redirect(w, r, "/", http.StatusSeeOther)
		}
		return
	}
	if err != nil {
		http.Error(w, "Could not load your account.", http.StatusBadGateway)
		return
	}
	var account struct {
		DID    string `json:"did"`
		Handle string `json:"handle"`
	}
	if err := json.Unmarshal(result, &account); err != nil || account.DID == "" || account.Handle == "" {
		http.Error(w, "The account response was incomplete.", http.StatusBadGateway)
		return
	}
	if account.DID != verified.DID {
		http.Error(w, "The account response did not match your session.", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = pages.ExecuteTemplate(w, "account", account)
}

func (a *webApp) logout(w http.ResponseWriter, r *http.Request) {
	if !checkForm(w, r) {
		return
	}
	if !a.clearSession(w, r, cookieValue(r, sessionCookie)) {
		return
	}
	setCookie(w, pendingCookie, "", -1)
	setCookie(w, csrfCookie, "", -1)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func needsLogin(err error) bool {
	return errors.Is(err, airlock.ErrRefreshUncertain) || errors.Is(err, airlock.ErrReauthenticationRequired)
}

func (a *webApp) clearSession(w http.ResponseWriter, r *http.Request, id string) bool {
	if id != "" {
		err := a.oauth.DeleteSession(r.Context(), id)
		if err != nil && !errors.Is(err, airlock.ErrReauthenticationRequired) {
			http.Error(w, "Could not clear your session. Try again.", http.StatusServiceUnavailable)
			return false
		}
	}
	setCookie(w, sessionCookie, "", -1)
	return true
}
