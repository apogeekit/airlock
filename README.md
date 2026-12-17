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

Call `oauth.GetSession(r.Context(), authenticatedID)` with the opaque ID
from the cookie, not the account DID.

`GetSession` returns an independent snapshot. It refreshes up to 30 seconds
early, capped at half the original token lifetime. Set `client.WithRefreshBuffer(0)`
to wait until expiry. Unknown expiry never triggers a time-based refresh.
Without a refresh token, the session remains usable until expiry, then returns
`model.ErrSessionExpired`.

Share one `MemorySessionStore` across clients in a process. Requests for the
same session share one refresh and read the committed credentials. Canceling
a request stops its wait, not an exchange that may have consumed the token.
If the server omits a new refresh token, the previous one is retained.

Use `sessions.Delete(ctx, authenticatedID)` on logout. Deletion or replacement
during refresh prevents the stale write (`storage.ErrSessionNotFound` or
`storage.ErrSessionChanged`). Do not `Save` a previously read snapshot after
`GetSession`. If a conflicting write retained a spent refresh token, the
memory store rejects its reuse with `storage.ErrSessionChanged`.

## Durable storage

`MemorySessionStore` loses sessions on restart. For multiple processes,
implement `storage.RefreshableSessionStore` with shared per-ID coordination.
Reload after acquiring the lock and commit only if the revision is unchanged.
Never retry the refresh callback on a write conflict or failed commit.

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
