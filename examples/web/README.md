# Airlock web example

Sign in with an AT Protocol handle or choose a provider for signup. View the
handle and DID returned by the account's PDS, then sign out. The example
requests the `atproto` scope and fetches `com.atproto.server.getSession`
through Airlock.

| Route | Purpose |
| --- | --- |
| `GET /` | Show sign-in and signup forms or the verified handle. |
| `GET /oauth/client-metadata.json` | Publish the public client document. |
| `POST /login` | Begin authorization and redirect to the provider. |
| `POST /signup` | Request account creation at the selected hosting provider. |
| `GET /oauth/callback` | Complete either flow and issue a fresh session cookie. |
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

Visit the public HTTPS origin in your browser. Enter a handle without an `@`
to sign in. To sign up, use the suggested `https://bsky.social` or enter
another provider’s HTTPS origin. The provider must advertise `prompt=create`
and can require an invite, email verification or CAPTCHA. It handles
registration and consent. The app publishes the public
signing key at `/oauth/client-metadata.json` and receives the redirect at
`/oauth/callback`. Keep the private signing key between runs so the metadata
continues to advertise the same key.

The example has no application user database. In your own app, look up
`login.Account.DID` on either callback before creating a local user. The
provider may have authenticated an existing account during signup.

## Session behavior

The browser keeps opaque IDs in secure, HTTP-only cookies. Tabs share a
pending browser ID. If its ten-minute cookie expires while the form is
open, reload the home page before submitting. Each attempt renews the
cookie and starts a separate ten-minute deadline for that attempt.

A failed callback leaves other attempts usable. The example supports one
signed-in account per browser. A successful callback clears the pending
cookie and sets a fresh authenticated session cookie.

Airlock keeps tokens and DPoP keys in memory. Open the account link to
make an authenticated XRPC request. The example checks that the returned
DID matches the signed-in account before displaying the current handle.

Use a single app process while trying the example. A restart clears pending
logins and sessions. Closing the browser can discard its session cookie while
the server still holds the session in memory. Signing out removes the app's
server-side session.

Run the handler tests from the repository root with `go test ./examples/web`.
