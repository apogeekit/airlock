# Storing logins and sessions

Airlock uses two independent stores. An application session can point to
an OAuth session without containing any protocol credentials.

| Record | Lookup | Lifetime |
| --- | --- | --- |
| Application session | The application's browser cookie | Defined by your application |
| Pending login | Initiating browser ID and unique OAuth state | Single use, at most ten minutes |
| OAuth session | Random `LoginResult.SessionID` created by Airlock | Until logout, invalidation or your retention limit |

`airlock.MemoryStores()` creates a fresh pair of stores. Share the pair
within one process. Restarting it loses both sets of records. The memory
session store holds sessions until deletion or replacement. Closing a
browser alone cannot trigger server-side cleanup.

## PostgreSQL pending logins

Apply [schema.sql](../storage/postgres/schema.sql) in your migration system
and provide an existing `*sql.DB` backed by a PostgreSQL driver. The adapter
does not register a driver, open a pool or modify a schema at startup.

```go
import (
    "github.com/apogeekit/airlock"
    "github.com/apogeekit/airlock/storage/postgres"
)

pending, err := postgres.NewTransactionStore(db, transactionKey)
if err != nil {
    return err
}
oauth, err := airlock.New(airlock.Config{
    BaseURL:    "https://login.example.com",
    SigningKey: signingKey,
    Stores: airlock.Stores{
        Transactions: pending,
        Sessions:     sharedSessions,
    },
})
```

`transactionKey` is a dedicated random AES key shared across instances.
`sharedSessions` is your authenticated [session store](#authenticated-sessions).
The PostgreSQL adapter covers pending authorizations only.

The table stores SHA-256 digests of the browser ID and state, an encrypted
record, and expiry in Unix nanoseconds. State is unique across browsers.
A matching [DELETE with RETURNING](https://www.postgresql.org/docs/17/sql-delete.html)
claims the record atomically. Schedule the cleanup statement in the schema
file to reclaim abandoned logins. Keep application and database clocks in
sync. A failed or ambiguous take may already have consumed the transaction.

## Implementing another transaction store

Implement `storage.TransactionStore`. Methods must be safe for concurrent
callers on different instances. Return `*storage.StorageError` for backend
failures, keeping private details in its cause.

1. Create a `storage.NewTransactionCipher(transactionKey)` once per process.
2. On `Save(ctx, browserID, tx)`, call `cipher.Seal(browserID, tx)`. Save the
   opaque bytes with the lookup digests and `tx.ExpiresAt`. Honor the context
   deadline, which may precede the transaction expiry. Permit several states
   per browser. Return `storage.ErrDuplicateState` for a live state collision.
3. On `Take(ctx, browserID, state)`, atomically fetch and remove the row for
   **both** lookup keys. A wrong browser must leave the record available.
   Missing, mismatched and expired lookups return `storage.ErrLoginNotFound`.
4. Call `cipher.Open(browserID, state, ciphertext)`. It authenticates both
   values, checks expiry and restores the original context, PKCE, signing
   key ID, private DPoP key and per-origin nonces. Reject a corrupt record.

Encryption by itself cannot guarantee single use. Restoring an old database
backup into the live flow can also restore consumed logins. Clear pending
records before accepting callbacks after a rollback.

## Authenticated sessions

Custom adapters are trusted with `*storage.Session`. The application should
only see `airlock.Account` and an opaque reference. Choose a separate
`storage.NewSessionCipher(sessionKey)`, index by a digest of the session ID,
store `cipher.Seal(sessionID, session)` and load via
`cipher.Open(sessionID, ciphertext)`. Do not persist ordinary JSON for
either record type. It omits the key material needed to use the tokens.

| Interface | Required behavior |
| --- | --- |
| `storage.SessionStore` | Save new logins, read independent snapshots and delete by opaque session ID. Return `storage.ErrSessionNotFound` for absent records. |
| `storage.RefreshableSessionStore` | Coordinate a single refresh per session revision across instances. Guard each commit against logout, replacement and competing rotations. |
| `storage.PDSNonceStore` | Atomically check `SameLogin` and the verified PDS, then update only that PDS origin's nonce on the existing session. |

For XRPC, implement all three. `airlock.NewSignIn` accepts the first alone.
Keep a generation or revision alongside the ciphertext. An expired access
token can still have a usable refresh token.

### Safe rotation

- Reload under per-ID coordination. Check the expected login before joining a
  refresh. If another caller already changed the access token, read its result.
- Durably reserve the revision before calling the supplied refresh function.
  Bound the work independently of a waiting HTTP request. Canceling one
  waiter must not expose an already spent token to another request.
- Commit a successful replacement only if that login and revision still
  exist. A nil result with no error means no rotation. Preserve the latest
  PDS nonce for a separate origin during rotation. When the PDS and token
  endpoint share an origin, the token response supplies that origin's nonce.
- Invalidate the attempted revision on `ErrInvalidGrant` or
  `ErrTokenSubjectMismatch`. Block reuse after `ErrRefreshUncertain`, a
  crash with a pending reservation, a lost lock or an ambiguous commit.
  Resolve the revision or require another login.
- Never recreate a deleted session from a stale snapshot or a nonce update.
  Return `storage.ErrSessionChanged` when a replacement login wins.

See [the in-memory implementation](../storage/session.go) for the concurrency
contract and [deployment](deployment.md) for key rotation.

### Testing a session store

In a Go test, import `github.com/apogeekit/airlock/airlocktest` and call
`session := airlocktest.NewSession(t)`. Pass the result to your store's
`Save` method, then check the result of `Get` with `session.SameLogin`.
Each call generates an independent DPoP key and nonce store. The helper
uses dummy tokens and example hosts and makes no network requests.
