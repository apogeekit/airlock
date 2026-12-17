# Airlock

Work-in-progress Go library for AT Protocol OAuth. The client verifies
identities, discovers OAuth metadata, and creates and refreshes server-side
sessions.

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
sessions := storage.NewMemorySessionStore()
oauth, err := client.NewATProtoOAuthClient(
    httpclient.NewHttpClient(nil),
    net.DefaultResolver,
    client.WithAuthorization(metadata, signingKey, store),
    client.WithSessionStore(sessions),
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

## Retrieve and refresh sessions

Use the opaque ID from the cookie, not the account DID.

```go
session, err := oauth.GetSession(r.Context(), authenticatedID)
if errors.Is(err, model.ErrReauthenticationRequired) {
    http.Error(w, "Sign in again", http.StatusUnauthorized)
    return
}
if err != nil {
    http.Error(w, "Session unavailable", http.StatusServiceUnavailable)
    return
}
```

`GetSession` returns an independent snapshot. It refreshes up to 30 seconds
early, capped at half the original token lifetime. Set `client.WithRefreshBuffer(0)`
to wait until expiry. Unknown expiry never triggers a time-based refresh.
Without a refresh token, the session remains usable until expiry, then returns
`model.ErrSessionExpired`.

Share one `MemorySessionStore` across clients in a process. Requests for the
same session share one refresh and read the committed credentials. Canceling
a request stops its wait, not an exchange that may have consumed the token.
If the server omits a new refresh token, the previous one is retained.

Use `oauth.DeleteSession(ctx, authenticatedID)` on logout. This deletes the
local session, not the authorization server's grant. A refresh cannot undo
logout or overwrite a replacement session.

Use `Save` for a new login or to update metadata and nonces. For the same
login, `MemorySessionStore` rejects changes to tokens, expiry, lifetime or
scope with `storage.ErrSessionChanged`. Only a coordinated `Refresh` can
replace credentials. `GetSession` already persists those changes.

`WithSessionStore` accepts any `storage.SessionStore`. Automatic rotation
requires `storage.RefreshableSessionStore`, implemented by `MemorySessionStore`.
A basic store can load and delete sessions, but requires login at expiry:
separate `Get` and `Save` calls cannot safely rotate a single-use token.

### Session errors

Use `errors.Is` for the action and `errors.As` for details:

- `model.ErrReauthenticationRequired`: missing session, expired token without
  refresh, unavailable signing key, invalid grant, or changed login. An
  `invalid_grant` rejection or mismatched DID invalidates the attempted revision.
- `model.ErrRefreshUncertain`: the server may have consumed the token, even
  on HTTP 502 or 504. Do not retry it. The memory store blocks that token
  until a new login or logout.
- `*model.StorageError`: a backend operation failed. If rotation succeeded but
  persistence failed, the old credentials must not be reused.
- `*model.TokenEndpointError`: inspect `StatusCode` and `Code` for exchange or
  refresh failures. `errors.Is(err, model.ErrInvalidGrant)` identifies an
  `invalid_grant` rejection, not a transient server failure.

## Durable storage

`MemorySessionStore` loses sessions on restart. For multiple processes,
implement `storage.RefreshableSessionStore` with shared per-ID coordination.
Reserve the revision durably before sending the refresh request. Commit or
invalidate only that revision. Never retry an unresolved rotation after a
timeout, lost lock or failed commit.

To persist a session, create a `model.SessionCipher`
with `model.NewSessionCipher(key)`. Store the bytes from
`cipher.Seal(sessionID, session)` and restore them with `cipher.Open(sessionID, data)`.
The encrypted record binds the tokens, DPoP private key, per-origin nonces,
handle and authorization context to that ID. Index records by the SHA-256
digest of the ID rather than storing a usable cookie value. Keep the dedicated
random AES key outside the database and rotate it before 2^32 writes per key.

## Checks

Requires Go 1.26 or later. The race check also requires cgo and a supported C compiler.

```sh
go test ./...
go vet ./...
go test -race ./...
```
