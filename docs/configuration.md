# Client configuration

Call `airlock.New` once and share the returned `*airlock.Client` across
handlers. Construction validates the configuration locally. It makes no
network requests and cannot verify public DNS, a reverse proxy or database
availability.

| `airlock.Config` field | Requirements and default |
| --- | --- |
| `BaseURL` | Required public HTTPS URL prefix. Omit the port, credentials, query and fragment. Airlock trims trailing slashes. |
| `ClientName` | Optional display name. Omitted from metadata when empty. |
| `SigningKey` | Required `*ecdsa.PrivateKey` on P-256 with matching public and private components. Airlock snapshots the key. |
| `Scope` | Space-separated OAuth scopes. The default is `atproto`. Include `atproto` in a custom value. |
| `Stores.Transactions` | Required `storage.TransactionStore` for pending logins. |
| `Stores.Sessions` | Required authenticated session store. See the capability table below. |
| `RefreshBuffer` | A `*time.Duration`. A nil pointer uses 30 seconds. A pointer to zero disables early refresh. Negative values fail construction. |
| `AllowTestHandles` | Defaults to false. Permits `.test` handles and `did:web` hosts for this client. HTTPS, address filtering and redirect restrictions still apply. |

## Published URLs

For `BaseURL: "https://login.example.com/backend"`, mount the following
paths externally, including the prefix.

| Path | Handler |
| --- | --- |
| `GET /backend/oauth/client-metadata.json` | `oauth.MetadataHandler()` |
| `GET /backend/oauth/callback` | Your application callback calling `oauth.CompleteAuthorization` |

The metadata URL is the client ID. The handler publishes a snapshot of the
same document used by the client, including the public key and redirect URI.
Incoming Host and forwarding headers cannot change its contents. The example
uses an origin without a prefix and mounts its routes at the site root.

## Choosing a client

| Constructor | Session store | Methods |
| --- | --- | --- |
| `New` | `airlock.SessionStore` combines `storage.RefreshableSessionStore` and `storage.PDSNonceStore`. | Sign-in, signup, account lookup, local logout, metadata, JSON and [binary XRPC](architecture.md#binary-xrpc) |
| `NewSignIn` | `storage.SessionStore` suffices. Refresh works if the store also implements `storage.RefreshableSessionStore`. | Sign-in, signup, account lookup, local logout and metadata |

Use `airlock.MemoryStores()` to allocate both stores for one process. For
custom backends, supply `airlock.Stores{Transactions: pending, Sessions: sessions}`.
The full constructor rejects missing refresh or atomic nonce support before
the first request. A basic store requires a new login at token expiry.

## Permissions

The configured scope is declared and requested on each authorization.
The identity-only baseline is `atproto`. Choose the least additional
[permissions](https://atproto.com/specs/permission) your operations need.
Airlock requires `transition:generic` alongside `transition:chat.bsky`.
Check the granted `Account.Scope` before initiating an operation. The server
may grant a subset. Scope syntax checks cannot establish provider support.

The example reads its configuration from the environment. Your application
can supply the key and settings from any source. The library does not change
behavior based on `APP_ENV` or inherit `http.DefaultTransport`.
