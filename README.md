# Airlock

Airlock adds AT Protocol sign-in to Go web applications. A user enters a
handle and approves your app on their authorization server. Your handler
receives a verified account DID and an opaque reference for future API calls.
Airlock keeps OAuth credentials on the server.

## Features and limits

- Confidential web clients with P-256 keys, verified handle discovery,
  authorization code exchange and refresh token rotation.
- Authenticated JSON XRPC queries and procedures with DPoP nonce handling.
- In-memory stores for development, encrypted records for durable storage
  and a PostgreSQL adapter for pending logins.

This is a pre-release API. The web app requires a public HTTPS hostname.
Public or native clients, direct DID or issuer login, remote grant revocation,
binary XRPC and a built-in distributed authenticated session store are outside
this release. See [protocol support](docs/architecture.md) and
[interoperability checks](docs/interop.md). The [changelog](CHANGELOG.md)
summarizes the release candidate.

## Installation

Use Go 1.26 or later. The library and web example use the Go standard library.
To evaluate this checkout from another Go module before publication, replace
the sample path with the absolute path to Airlock.

```sh
go mod edit -replace=github.com/apogeekit/airlock=/path/to/airlock
go get github.com/apogeekit/airlock@v0.0.0
```

To run the example from this checkout, skip the module setup and follow
[Getting started](docs/getting-started.md).

## Quick start

Create one client at startup with your persistent P-256 signing key.
This requests the default `atproto` scope for sign-in.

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

In your login handler, create a random browser ID or use your existing
anonymous browser session ID. Keep it available through the redirect.

```go
redirect, err := oauth.StartAuthorization(r.Context(), handle, browserID)
if err != nil {
    http.Error(w, "Could not start sign-in", http.StatusBadRequest)
    return
}
http.Redirect(w, r, redirect, http.StatusSeeOther)
```

At `GET /oauth/callback`, retrieve the same browser ID and pass the original
query. Airlock saves the new OAuth session before returning success.

```go
login, err := oauth.CompleteAuthorization(r.Context(), airlock.Callback{
    BrowserID: browserID,
    RawQuery:  r.URL.RawQuery,
})
if err != nil {
    http.Error(w, "Start sign-in again", http.StatusBadRequest)
    return
}
// Link login.Account.DID to the local user and store login.SessionID
// in the new authenticated application session.
```

## Working example

The [six-route web app](examples/web/) includes key loading, form protection,
cookies, metadata, sign-in, an authenticated account request and local logout.
Follow its [setup instructions](examples/web/README.md), then run
`go run ./examples/web`.

## Public API

| Operation | Use |
| --- | --- |
| `New(Config)` | Create a full client with refresh and atomic PDS nonce support. |
| `NewSignIn(Config)` | Use a basic session store for sign-in without XRPC. |
| `MetadataHandler()` | Serve the configured public document. |
| `StartAuthorization(ctx, handle, browserID)` | Start a login and obtain the redirect URL. |
| `CompleteAuthorization(ctx, Callback)` | Consume a pending login and return `*LoginResult`. |
| `GetSession(ctx, sessionID)` | Return `*Account` after any necessary refresh. |
| `Query` and `Procedure` | Make a JSON GET or POST to the verified PDS. |
| `DeleteSession(ctx, sessionID)` | End one local OAuth session. |

The [identity](identity/) and [discovery](discovery/) packages also work
independently of OAuth. See the [configuration reference](docs/configuration.md),
[executable examples](example_test.go) and [migration guide](docs/migration.md).

## Session storage

Your app controls its users, browser sessions and cookies. Use the verified
DID as the account link. Retain the opaque OAuth session ID only while the
app needs authorized access. Handles can change, and one DID can have many
sessions. Airlock manages pending transactions, keys, tokens and refreshes.

`MemoryStores()` loses all state on restart. For production, read the
[storage contracts and PostgreSQL setup](docs/storage.md).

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
