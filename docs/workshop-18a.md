# What the first web integration required

We built the six-route [web example](../examples/web/) against commit
`58f4b47` before changing the library. These notes describe that API and
the decisions it left to the application.

| Task | What we had to look up or repeat | Consequence for the API |
| --- | --- | --- |
| Initialize a client | Import four packages, convert the key to uncompressed SEC 1 bytes, choose the HTTP client and TXT resolver, then pair two dependent options. | Take the P-256 key and both stores in one configuration. Supply safe network defaults. |
| Serve metadata | Read `model/client.go` to find the derived paths, then keep the metadata around to encode it in a second place. | Publish the exact document used for sign-in through a handler. |
| Request sign-in | Repeat the scope in the metadata and in each start call. Keep track of which string argument is the browser ID. | Use the configured scope, defaulting to `atproto`. |
| Handle the redirect | Pass the untouched query and initiating browser ID in the right order. A callback can consume the login even on error. | Name the callback fields and explain when to start over. |
| Establish a session | Generate another ID, save the credential-bearing result into the same store the client reads, and set a cookie only after the save succeeds. | Move the ID rotation and save into callback completion. Return the verified account and an opaque reference. |
| Display the account | Find the login DID under `Session.AuthorizationContext.Identity`. Decode a separate XRPC response to render selected fields. | Return a small account value directly. Treat the XRPC request as a separate operation that may fail after a successful login. |
| Sign out | Read `client/session.go` to learn how a missing login is reported by DeleteSession. | Document the errors a web handler can safely treat as already signed out. |

The app still knows how to load its private key, protect forms, set and clear
cookies, associate a DID with a local user, and choose where to redirect.
A deployment still needs a public HTTPS origin that serves the metadata
directly. The existing service on port 8080 also made a fixed default
development port inconvenient on the first run.
