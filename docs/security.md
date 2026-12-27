# Security guide

## Application identity and cookies

Use the verified `LoginResult.Account.DID` to link an AT Protocol account to
a local user. A handle is a mutable display value. Require the intended local
user to be authenticated before linking an additional identity. Keep the app's
permissions, session lifetime and account-linking rules under app control.

Offer signup only for providers you want to support. If you restrict
providers, enforce that list in the handler too. A successful signup
callback can identify a returning user. Check the verified DID before
creating an application user or granting access.

Keep one unpredictable browser ID across pending sign-ins and signups in the same
browser. Pass the raw callback query unchanged. Airlock uses OAuth state
to distinguish attempts. A failed callback must leave the shared browser
binding available to other tabs. Rotate the application session on success
and clear the pending binding on successful sign-in or logout.

An existing session middleware can store `login.SessionID` on the server.
The example uses a dedicated `__Host-` cookie with `Secure`, `HttpOnly`,
`Path=/`, no Domain and `SameSite=Lax` so the browser sends the pending ID
on a top-level GET callback. See [cookie attributes](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie).
Protect sign-in, signup and logout forms against cross-site submissions. Restrict return
destinations to trusted local routes. Clear local references at logout and
arrange cleanup of abandoned OAuth grants in storage.

## Keys and credentials

Keep the application P-256 signing key in a secret manager or a restricted
key file. The metadata handler publishes only its public key. Use different
keys for application signing, transaction encryption and session encryption.
Airlock creates a fresh DPoP key for each authorization.

Both storage ciphers accept 16, 24 or 32 random bytes. Keep keys separate
from database records and backups. With the Go
[random-nonce GCM implementation](https://pkg.go.dev/crypto/cipher#NewGCMWithRandomNonce),
rotate each key before 2^32 seals in total across all instances. Count every
rewrite, including nonce updates. See [key rotation](deployment.md#rotating-keys).

Treat session IDs, callback queries, authorization codes, OAuth state, PKCE
verifiers, private keys, cookies, proofs and tokens as secrets. Redact them
at the proxy, app, tracing and database layers. Avoid logging request objects,
form bodies or storage errors' underlying causes. Login results omit session
IDs from JSON and formatted output. Directly logging the field still leaks it.
Use `Cache-Control: no-store` and `Referrer-Policy: no-referrer` on callback
and account pages.

## Outbound HTTP and API access

Airlock requires HTTPS for outbound requests, disables proxies, rejects
redirects, checks all resolved addresses and dials a validated IP directly.
It ignores `APP_ENV` and the mutable global HTTP transport. These controls
also apply when `AllowTestHandles` is enabled. Apply egress policy and
request limits at deployment boundaries as well.

Select XRPC methods and validate input in your application. A caller should
never be able to choose an arbitrary operation to run under someone else's
grant. Treat server messages and display names as untrusted text. Avoid
automatic retries of writes with an unknown outcome.

See [SECURITY.md](../SECURITY.md) for private reporting.
