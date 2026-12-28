# Airlock

Airlock adds AT Protocol sign-in and signup to Go web applications. Users
can sign in with a handle or start account creation with a hosting provider.
Your handler receives a verified account DID and an opaque reference for
future API calls. Airlock keeps OAuth credentials on the server.

## Features and limits

- Confidential web clients with P-256 keys, verified handle discovery,
  authorization code exchange and refresh token rotation.
- Authenticated JSON XRPC queries and procedures, bounded binary uploads
  and downloads, and DPoP nonce handling.
- In-memory stores for development, encrypted records for durable storage
  and optional PostgreSQL stores for pending logins and OAuth sessions.

This is a pre-release API. The web app requires a public HTTPS hostname.
Public or native clients, direct DID login, generic issuer login, remote grant revocation
and streaming XRPC are outside this release. See [protocol support](docs/architecture.md)
and [interoperability checks](docs/interop.md). The [changelog](CHANGELOG.md)
summarizes the release candidate.

## Installation

Use Go 1.26 or later. The library and web example use the Go standard library.
Install the pre-release API from your application's Go module.

```sh
go get github.com/apogeekit/airlock@1602aa1
```

The pinned revision predates signup and binary XRPC. To try these methods, use
[this checkout in your module](CONTRIBUTING.md#trying-local-changes-in-another-module)
and see the [executable examples](example_test.go).

## Quick start

Create one client at startup with your persistent P-256 signing key.
This requests the default `atproto` scope for both flows.

```go
import (
    "crypto/ecdsa"
    "net/http"

    "github.com/apogeekit/airlock"
)

func newOAuth(mux *http.ServeMux, signingKey *ecdsa.PrivateKey) (*airlock.Client, error) {
    oauth, err := airlock.New(airlock.Config{
        BaseURL:    "https://login.example.com",
        ClientName: "Example",
        SigningKey: signingKey,
        Stores:     airlock.MemoryStores(),
    })
    if err != nil {
        return nil, err
    }
    mux.Handle("GET /oauth/client-metadata.json", oauth.MetadataHandler())
    return oauth, nil
}
```

Use an existing anonymous browser session ID or create a random one when
serving the login form. Reuse it across tabs until sign-in succeeds.
Airlock assigns each attempt a separate OAuth state.

```go
redirect, err := oauth.StartAuthorization(r.Context(), handle, browserID)
if err != nil {
    http.Error(w, "Could not start sign-in", http.StatusBadRequest)
    return
}
http.Redirect(w, r, redirect, http.StatusSeeOther)
```

For signup, let the user select a provider and pass its HTTPS origin. A
provider must advertise `create` in `prompt_values_supported`. You can offer
another provider or handle sign-in when signup is unavailable. The handler
below uses the standard `errors` package.

```go
redirect, err := oauth.StartSignup(r.Context(), "https://bsky.social", browserID)
if errors.Is(err, airlock.ErrSignupUnsupported) {
    http.Error(w, "Choose another hosting provider.", http.StatusBadRequest)
    return
}
if err != nil {
    http.Error(w, "Could not start signup", http.StatusBadRequest)
    return
}
http.Redirect(w, r, redirect, http.StatusSeeOther)
```

Both flows use `GET /oauth/callback`. Retrieve the same browser ID and pass
the original query. Airlock saves the OAuth session before returning success.

```go
login, err := oauth.CompleteAuthorization(r.Context(), airlock.Callback{
    BrowserID: browserID,
    RawQuery:  r.URL.RawQuery,
})
if err != nil {
    http.Error(w, "Start sign-in again", http.StatusBadRequest)
    return
}
// Look up the local user by login.Account.DID and store login.SessionID
// in a fresh authenticated application session.
```

**AT Protocol accounts and application users are separate.** The provider
handles registration, passwords, verification, CAPTCHA and invite codes.
It may authenticate an existing account even after `StartSignup`. Look up
the verified DID first. Create a local user only if the DID is new to the
app and your registration policy allows it. See [signup verification](docs/architecture.md#from-provider-to-verified-account).

## Working example

The [web app](examples/web/) includes key loading, form protection, cookies,
metadata, sign-in, signup, an authenticated account request and local logout.
Follow its [setup instructions](examples/web/README.md), then run
`go run ./examples/web`.

## Public API

| Operation | Use |
| --- | --- |
| `New(Config)` | Create a full client with refresh and atomic PDS nonce support. |
| `NewSignIn(Config)` | Use a basic session store for sign-in and signup without XRPC. |
| `MetadataHandler()` | Serve the configured public document. |
| `StartAuthorization(ctx, handle, browserID)` | Start a login and obtain the redirect URL. |
| `StartSignup(ctx, providerOrigin, browserID)` | Request signup at a supporting PDS or entryway and obtain the redirect URL. |
| `CompleteAuthorization(ctx, Callback)` | Consume a pending login and return `*LoginResult`. |
| `GetSession(ctx, sessionID)` | Return `*Account` after any necessary refresh. |
| `Query` and `Procedure` | Make a JSON GET or POST to the verified PDS. |
| `Upload` and `Download` | [Send bytes for a JSON reply or fetch bytes and their media type](docs/architecture.md#binary-xrpc) with an explicit byte limit. |
| `DeleteSession(ctx, sessionID)` | End one local OAuth session. |

The [identity](identity/) and [discovery](discovery/) packages also work
independently of OAuth. See the [configuration reference](docs/configuration.md),
[executable examples](example_test.go) and [migration guide](docs/migration.md).

## Session storage

Your app controls its users, browser sessions and cookies. Use the verified
DID as the account link. Retain the opaque OAuth session ID only while the
app needs authorized access. Handles can change, and one DID can have many
sessions. Airlock manages pending transactions, keys, tokens and refreshes.

`MemoryStores()` loses all state on restart. For shared storage, plug in
your own adapters or use either [PostgreSQL store](docs/storage.md#optional-postgresql-stores)
with your existing connection pool.

## Error handling

Use `errors.Is(err, airlock.ErrReauthenticationRequired)` to ask for a new
login. If `errors.Is(err, airlock.ErrRefreshUncertain)` is true, the previous
token may already be spent. Stop using that session. See [error recovery](docs/errors.md)
before retrying any operation.

## Production deployment

Publish metadata directly over HTTPS, protect the signing and storage keys,
and share both stores across instances. Review [security](docs/security.md)
and the [deployment checklist](docs/deployment.md) before accepting users.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for local checks and
[SECURITY.md](SECURITY.md) for private reports.

## License

[MIT](LICENSE).
