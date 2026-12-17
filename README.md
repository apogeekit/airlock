# Airlock

Work-in-progress Go library for AT Protocol OAuth. The client verifies
identities, discovers OAuth metadata, and completes authorization to create
a server-side session.

## Configure the client

Use your application's P-256 `signingKey` to build the metadata and publish
the resulting JSON at `metadata.ClientID`. Create the client and stores once
and share them across requests.

```go
publicKeySEC1, err := signingKey.PublicKey.Bytes()
if err != nil {
    return err
}
metadata, err := model.NewClientMetadata(publicKeySEC1, model.ClientConfig{
    BaseURL:    "https://backend.example",
    ClientName: "Example App",
    Scope:      "atproto",
})
if err != nil {
    return err
}

store := storage.NewMemoryTransactionStore()
var sessions storage.SessionStore = storage.NewMemorySessionStore()
oauth, err := client.NewATProtoOAuthClient(
    httpclient.NewHttpClient(nil),
    net.DefaultResolver,
    client.WithAuthorization(metadata, signingKey, store),
)
if err != nil {
    return err
}
```

`Scope` is a space-separated list and must include `atproto`. Use `atproto`
alone for sign-in only. Include `transition:generic` if you declare
`transition:chat.bsky`. See the
[AT Protocol OAuth specification](https://atproto.com/specs/oauth#authorization-scopes).

Omit `WithAuthorization` if you only need identity resolution and discovery.

## Start authorization

Your application manages the browser session cookie. Pass its opaque session ID
to `StartAuthorization` and redirect only on success:

```go
redirectURL, err := oauth.StartAuthorization(r.Context(), handle, "atproto", sessionID)
if err != nil {
    http.Error(w, "Could not start sign-in", http.StatusInternalServerError)
    return
}
http.Redirect(w, r, redirectURL, http.StatusSeeOther)
```

Airlock limits `store.Save` to the earlier of the caller's deadline and the
PAR request URI's expiration. If the store reports success too late,
`StartAuthorization` returns an error and no URL. Redirect promptly on success.

`storage.NewMemoryTransactionStore()` keeps transactions in one process only.
They are lost on restart. A durable `storage.TransactionStore` will need
explicit support for restoring the DPoP private key and nonces: ordinary JSON
omits both.

## Complete authorization

In the callback handler, use the same opaque browser session ID that started
the login. Pass the raw query so Airlock can detect malformed and duplicate
parameters:

```go
session, err := oauth.CompleteAuthorization(r.Context(), r.URL.RawQuery, sessionID)
if err != nil {
    http.Error(w, "Could not complete sign-in", http.StatusBadRequest)
    return
}
// Rotate the browser session ID after sign-in (using crypto/rand).
authenticatedID := rand.Text()
if err := sessions.Save(r.Context(), authenticatedID, session); err != nil {
    http.Error(w, "Could not save session", http.StatusInternalServerError)
    return
}
// Give the browser only authenticatedID in a secure, HttpOnly cookie.
```

The pending login has a ten-minute deadline. Airlock consumes it once, even
if the user declines or the token exchange fails. Start a new login rather
than replaying the callback.

Use `session.Scope` for the permissions actually granted. A zero
`session.AccessTokenExpiresAt` means the server did not provide a lifetime.
Keep the session and its DPoP key together. Do not log the callback query or
tokens, or send the session to the browser. JSON omits the credentials and
cannot restore a usable session.

## Store authenticated sessions

Use `sessions.Get(ctx, authenticatedID)` on later requests. Each call returns
an independent copy. Call `Save` again to persist token or nonce changes, and
`Delete` on logout. `Get` and `Delete` return `storage.ErrSessionNotFound` for
a missing ID. Never use the DID as the key: one account can have multiple
sessions with different DPoP keys.

`MemorySessionStore` keeps sessions until deletion or process exit, even if
the access token expires. Individual operations are safe for concurrent use;
a `Get` followed by a `Save` is not an atomic update.

To implement a durable `storage.SessionStore`, create a `model.SessionCipher`
with `model.NewSessionCipher(key)`. Store the bytes from
`cipher.Seal(sessionID, session)` and restore them with `cipher.Open(sessionID, data)`.
The encrypted record binds the tokens, DPoP private key, per-origin nonces,
handle and authorization context to that ID. Index records by the SHA-256
digest of the ID rather than storing a usable cookie value. Keep the dedicated
random AES key outside the database and rotate it before 2^32 writes per key.

## Check whether to refresh

`session.NeedsRefresh(now, model.DefaultRefreshBuffer)` checks 30 seconds
ahead, capped at half the token lifetime. Pass zero or use
`session.IsAccessTokenExpired(now)` to check only the deadline.

If `session.CanRefresh()` is false, `NeedsRefresh` becomes true only at
expiry, when a new login is required. Update `AccessTokenLifetime` and
`AccessTokenExpiresAt` together. If `expires_in` is absent, zero both fields
and rely on server rejection instead of time-based refresh.

## Checks

Requires Go 1.26 or later. The race check also requires cgo and a supported C compiler.

```sh
go test ./...
go vet ./...
go test -race ./...
```
