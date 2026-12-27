# Getting started

Start with the [web example](../examples/web/README.md). It needs Go 1.26,
a P-256 signing key and a public HTTPS hostname. The authorization server
discovers your client automatically.

## 1. Check the source

Run these commands at the root of a checkout containing the `airlock` package.

```sh
go version
go test ./...
```

## 2. Choose a public URL

Pick a hostname you control, such as `login.example.com`. Point an HTTPS
reverse proxy or tunnel at `http://127.0.0.1:8787` on the machine running the
example. Preserve the public Host header. Disable logging of callback queries
and cookies. Keep the loopback listener private.

For example, if DNS already points to a web server running the example, this
[Caddy configuration](https://caddyserver.com/docs/quick-starts/reverse-proxy)
forwards the entire site. Replace the placeholder domain. Caddy needs access
to ports 80 and 443 for its usual certificate setup.

```caddyfile
login.example.com {
    reverse_proxy 127.0.0.1:8787
}
```

The user's authorization server fetches the public metadata document itself.
A private URL, a login prompt or a tunnel warning page prevents that fetch.
Airlock implements confidential web clients, so the
[public localhost client exception](https://atproto.com/specs/oauth#localhost-client-development)
does not apply.

## 3. Create the key and run the server

Generate a key once and keep it outside the checkout. In a POSIX shell with
OpenSSL installed, adjust the public hostname and run the following.

```sh
export AIRLOCK_PUBLIC_ORIGIN=https://login.example.com
export AIRLOCK_SIGNING_KEY_FILE="$HOME/.config/airlock-example/signing.pem"
mkdir -p "$HOME/.config/airlock-example"
chmod 700 "$HOME/.config/airlock-example"
if [ ! -e "$AIRLOCK_SIGNING_KEY_FILE" ]; then
    (umask 077 && openssl ecparam -name prime256v1 -genkey -noout -out "$AIRLOCK_SIGNING_KEY_FILE")
fi
go run ./examples/web
```

The example reads the two environment variables in
[.env.example](../examples/web/.env.example) directly. It does not load a
dotenv file. The library itself never reads `APP_ENV`.

## 4. Check the public document

From a second terminal, substitute your hostname.

```sh
curl -i https://login.example.com/oauth/client-metadata.json
```

Expect HTTP 200, `Content-Type: application/json`, a `client_id` matching
the full URL and a `redirect_uris` entry ending in `/oauth/callback`.
Do not follow redirects during this check. The document should show only
public key material. See the [metadata requirements](https://atproto.com/specs/oauth).

## 5. Sign in or sign up

Open the public HTTPS home page. Enter your handle without an `@` to sign
in, or choose a [compatible hosting provider](architecture.md#from-provider-to-verified-account)
and select **Sign up**. Complete registration or sign-in and approve the
request on the provider's site. Back on the home page, check
the account handle, open **View your account** and compare the displayed
DID to your account. Sign out and revisit `/me` to confirm the session ended.

If login fails, first recheck the public document and browser cookies. The
example needs one running process for both halves of the login. An expired
or rejected login requires starting again from the home page. For a
credential-free network check, follow [the discovery test](interop.md).

## 6. Integrate with your application

Create one client at startup. Serve its metadata outside your authentication
middleware. Keep your existing anonymous browser session ID through the
redirect and give it to both authorization methods. After callback success,
use the verified DID to find or create your user and rotate your application
session. Store the returned OAuth session ID on that new session if you need
future API access.

For sign-in alone, you can remove the OAuth credentials immediately by
calling `DeleteSession` after establishing the application identity. An
application with its own session store need not expose an OAuth session ID
in the browser. The example uses a dedicated cookie because it has no user
database. See [storage](storage.md) and [security](security.md).
