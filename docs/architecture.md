# Identity, authorization and sessions

## What Airlock supports

Airlock implements the confidential web-client flow of the
[AT Protocol OAuth profile](https://atproto.com/specs/oauth). Start sign-in
with a handle or signup with a provider origin. Supported identity methods
are `did:plc` and hostname-only `did:web`. The client uses authorization code with S256 PKCE, pushed
authorization requests (PAR), ES256 private-key JWT assertions, DPoP,
issuer checking and optional refresh tokens. The public metadata includes
one inline P-256 public key.

Airlock does not implement native or public clients, localhost client IDs,
direct DID login, generic issuer login, implicit or password grants,
dynamic registration, remote revocation, multi-key signing or background
refresh. XRPC handles JSON and buffered binary data on the account's PDS.
Streaming, subscriptions and arbitrary service proxy headers are outside
the API.

## From handle to login

1. **Find the account.** Airlock checks handle syntax, looks up the DNS TXT
   record and checks the well-known HTTPS endpoint. Conflicting valid DIDs
   fail. A valid DNS match can survive an HTTPS transport failure.
2. **Verify ownership.** The DID document must have the requested ID and
   claim the normalized handle. Its PDS service supplies the resource origin.
   Airlock verifies the resource metadata, the advertised issuer and the
   authorization server's capabilities.
3. **Start authorization.** Airlock creates state, PKCE and a new DPoP key.
   It pushes the request with a signed client assertion, records the server
   nonce and saves the transaction under the initiating browser ID and state.
   The save deadline is the earlier of the caller's deadline and the PAR
   reference expiry. Redirect promptly.
4. **Handle the callback.** Airlock parses the untouched query, rejects
   malformed or duplicate fields and takes the matching transaction once.
   It checks the issuer even on denial. A valid transaction expires after
   ten minutes, independently of the shorter PAR reference lifetime.
5. **Establish the grant.** The code exchange uses the original verifier
   and keys. The token subject must match the verified DID. Airlock persists
   the credentials under a new session ID before returning a login result.

For independent lookups, `identity.ResolveHandle` checks the forward link,
`identity.ResolveDID` fetches the matching document and `identity.Resolve`
verifies both directions. `discovery.Discover` adds OAuth metadata validation.
These APIs need no application key or session stores.

## From provider to verified account

1. **Choose a provider.** Pass a PDS or shared entryway HTTPS origin, such
   as `https://bsky.social`, to `StartSignup`. Omit credentials, paths,
   queries, fragments and the default port. A trailing root slash is fine.
2. **Discover the issuer.** Airlock looks for protected resource metadata
   and follows its single advertised authorization server. An HTTP 404 at
   the resource endpoint allows direct authorization server discovery on
   the provider origin. Malformed or conflicting metadata stops the attempt.
3. **Request signup.** The validated server must advertise `create` in
   `prompt_values_supported`. Otherwise Airlock returns `ErrSignupUnsupported`
   before PAR. Airlock pushes [`prompt=create`](https://openid.net/specs/openid-connect-prompt-create-1_0.html)
   without a `login_hint`. It binds the issuer and the usual browser, state,
   PKCE and DPoP values. The redirect adds only `client_id` and `request_uri`.
4. **Verify the account.** After checking the callback issuer and exchanging
   the code, Airlock resolves the token's `sub` as a DID and checks the
   document ID. The document's PDS can differ from the starting provider.
   Its protected resource metadata is mandatory. Airlock fetches the
   advertised server's metadata again and requires an exact match with the
   initiating issuer, following the [identity authentication rules](https://atproto.com/specs/oauth#identity-authentication).
5. **Verify the handle.** The DID document must claim a handle that resolves
   back to the same DID under the usual DNS and HTTPS checks. If verification
   fails, Airlock consumes the attempt without saving a session. If the
   provider already created the account, the user can retry by handle once
   its records are available.

The same `CompleteAuthorization` and `LoginResult` serve both flows.
The provider can authorize an existing account. Use the verified DID to
find or provision the application user.

## Sessions and XRPC

`GetSession` reads a snapshot and coordinates a refresh when needed. The
default lead time is 30 seconds, capped at half the original token lifetime.
Unknown expiry cannot trigger a timed refresh. A missing replacement refresh
token retains the previous one. A session without a refresh token remains
usable until expiry or rejection.

Choose the [Lexicon NSID](https://atproto.com/specs/nsid) in application code.
`Query` accepts `url.Values`, including repeated parameters. `Procedure`
accepts `json.RawMessage`, or nil when no input is required. Request the
necessary permissions before sending writes.

```go
data, err := oauth.Query(ctx, sessionID, "com.atproto.server.getSession", nil)
if err != nil {
    return err
}
var profile struct {
    DID string `json:"did"`
}
if err := json.Unmarshal(data, &profile); err != nil {
    return err
}
```

```go
body, err := json.Marshal(recordInput)
if err != nil {
    return err
}
created, err := oauth.Procedure(ctx, sessionID, "com.atproto.repo.createRecord", body)
```

JSON responses are limited to 1 MiB, with a 64 KiB cap for server errors.
An empty successful procedure returns nil. Airlock records the PDS nonce
on the current login before retrying. Only an explicit HTTP 401 DPoP
challenge can trigger an XRPC retry, at most once for a nonce and once
for a coordinated refresh. A transport error after a procedure can leave
its outcome unknown. See [error recovery](errors.md).

## Binary XRPC

Both methods use the same verified PDS, DPoP proofs, retry limits and
session store as JSON calls. Supply a positive `maxBytes` up to
`airlock.MaxBinarySize` (64 MiB). Choose a smaller application limit
where possible. Each transfer buffers the payload in memory.

- `ProcedureBytes(ctx, sessionID, nsid, contentType, body, maxBytes)` sends
  a nonempty `[]byte` as the entire POST body. It checks the input limit
  before copying the bytes and sets the length from `len(body)`. The
  return value is `json.RawMessage` with the usual 1 MiB limit.
- `QueryBytes(ctx, sessionID, nsid, params, maxBytes)` returns `([]byte,
  string, error)`. The string is the declared Content-Type, including
  parameters. Airlock requires HTTP 200, a single concrete media type
  and identity encoding.
  It checks the declared length when available and reads at most one
  byte beyond the limit to detect overflow. Errors return no payload or
  content type. PDS errors still have a separate 64 KiB limit.

For [blobs](https://atproto.com/specs/blob), request the appropriate
[`blob` permission](https://atproto.com/specs/permission#blob) and check
the grant before uploading. Decode and validate the returned `blob`
object and reference it in a record before trying to download it.

| Operation | Lexicon | Input |
| --- | --- | --- |
| Upload | [`com.atproto.repo.uploadBlob`](https://github.com/bluesky-social/atproto/blob/main/lexicons/com/atproto/repo/uploadBlob.json) | Raw bytes and a media type |
| Read a public blob | [`com.atproto.sync.getBlob`](https://github.com/bluesky-social/atproto/blob/main/lexicons/com/atproto/sync/getBlob.json) | `did`, `cid` |
| Read a Space blob | [`com.atproto.space.getBlob`](https://github.com/bluesky-social/atproto/blob/main/lexicons/com/atproto/space/getBlob.json) | `space` (the Space URI), `repo` (the account DID), `cid` |

Even public reads use the session's PDS and require a DPoP nonce in the
response. PDS redirects to external storage are rejected. For
[Spaces](https://atproto.com/guides/spaces-data), use the account's own
repository with the appropriate Space grant. Airlock does not obtain
delegated Space credentials. Keep private content out of public caches
and never fall back to a public query after a denied Space read.

Applications authorize access to the source bytes, limit input before
buffering, verify the returned content and handle storage and safe media
delivery. Treat both the bytes and declared media type as untrusted.
