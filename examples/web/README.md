# Airlock web example

Sign in with an AT Protocol handle, view the handle and DID returned by the
account's PDS, and sign out. The example requests the `atproto` scope and
fetches `com.atproto.server.getSession` through Airlock.

| Route | Purpose |
| --- | --- |
| `GET /` | Show a sign-in form or the verified handle. |
| `GET /oauth/client-metadata.json` | Publish the public client document. |
| `POST /login` | Begin authorization and redirect to the provider. |
| `GET /oauth/callback` | Complete sign-in and issue a fresh session cookie. |
| `GET /me` | Request the account from the PDS. |
| `POST /logout` | Delete the local OAuth session and clear cookies. |

## Run it

The [setup guide](../../docs/getting-started.md) includes a reverse proxy
example and a public metadata check.

Use Go 1.26 or later. Generate a persistent P-256 signing key in a private
directory outside the repository.

```sh
mkdir -p "$HOME/.config/airlock-example"
chmod 700 "$HOME/.config/airlock-example"
if [ ! -e "$HOME/.config/airlock-example/signing.pem" ]; then
    (umask 077 && openssl ecparam -name prime256v1 -genkey -noout -out "$HOME/.config/airlock-example/signing.pem")
fi
```

Expose the app through an HTTPS reverse proxy or tunnel on a public hostname.
Forward traffic to `http://127.0.0.1:8787` and preserve the external Host
header. The authorization server must be able to reach the same hostname and
fetch the metadata without an authentication prompt. Disable access logging
of query strings at the proxy or tunnel, especially on `/oauth/callback`.

From the repository root, set the two environment variables shown in
[.env.example](.env.example) and start the app. Supply the public HTTPS
origin without a path or explicit port.

```sh
export AIRLOCK_PUBLIC_ORIGIN=https://airlock.example.org
export AIRLOCK_SIGNING_KEY_FILE="$HOME/.config/airlock-example/signing.pem"
go run ./examples/web
```

Visit the public HTTPS origin in your browser and enter a handle without an `@`.
Approve the login on the provider’s site. The app publishes the public
signing key at `/oauth/client-metadata.json` and receives the redirect at
`/oauth/callback`. Keep the private signing key between runs so the metadata
continues to advertise the same key.

## Session behavior

The browser keeps opaque IDs in secure, HTTP-only cookies. Pending logins
expire after ten minutes. Airlock saves each authenticated session under a
fresh ID and keeps its tokens and DPoP keys in memory. The callback puts
that ID in the session cookie and redirects to the home page. Open the
account link to make the authenticated XRPC request. Use a single app
process while trying the example. A restart clears pending logins and sessions.
Closing the browser can discard its session cookie while the server still holds
the session in memory. Signing out removes the app's server-side session.

Run the handler tests from the repository root with `go test ./examples/web`.
