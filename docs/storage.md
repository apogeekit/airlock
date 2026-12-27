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

## Optional PostgreSQL stores

Choose either store independently or use both. Apply the corresponding
SQL file once through your application's migration system.

| Constructor | Migration | Table |
| --- | --- | --- |
| `postgres.NewTransactionStore` | [schema.sql](../storage/postgres/schema.sql) | `airlock_pending_logins` |
| `postgres.NewSessionStore` or `postgres.NewSessionStoreWithConfig` | [sessions.sql](../storage/postgres/sessions.sql) | `airlock_sessions` |

If you already use the pending-login store, apply only the new session
migration to add authenticated sessions. You can also keep your existing
[session store](#authenticated-sessions) without a migration.

Supply an open `*sql.DB` using your PostgreSQL driver and a dedicated random
AES key (16, 24 or 32 bytes) per store. Share the keys across instances
and keep them outside the database. The application owns the pool and its
health checks. The constructors do not register a driver, open a connection
or run migrations.

```go
import (
    "crypto/ecdsa"
    "database/sql"

    "github.com/apogeekit/airlock"
    "github.com/apogeekit/airlock/storage/postgres"
)

func newOAuth(db *sql.DB, signingKey *ecdsa.PrivateKey, transactionKey, sessionKey []byte) (*airlock.Client, error) {
    pending, err := postgres.NewTransactionStore(db, transactionKey)
    if err != nil {
        return nil, err
    }
    sessions, err := postgres.NewSessionStore(db, sessionKey)
    if err != nil {
        return nil, err
    }
    return airlock.New(airlock.Config{
        BaseURL:    "https://login.example.com",
        SigningKey: signingKey,
        Stores:     airlock.Stores{Transactions: pending, Sessions: sessions},
    })
}
```

### PostgreSQL pending logins

The table stores SHA-256 digests of the browser ID and state, an encrypted
record, and expiry in Unix nanoseconds. State is unique across browsers.
A matching [DELETE with RETURNING](https://www.postgresql.org/docs/17/sql-delete.html)
claims the record atomically. Schedule the cleanup statement in the schema
file to reclaim abandoned logins. Keep application and database clocks in
sync. A failed or ambiguous take may already have consumed the transaction.

### PostgreSQL authenticated sessions

Keep `login.SessionID` in your application session after a successful
callback. Pass it to `oauth.GetSession`, `oauth.Query` or `oauth.Procedure`
on any instance. On logout, call `oauth.DeleteSession` and remove the
application reference. A second login for the same DID has its own ID.

The store indexes a SHA-256 digest of the opaque ID. `storage.SessionCipher`
binds the credentials, private DPoP key and per-origin nonces to that ID.
The store keeps expired access tokens so Airlock can refresh them. Repeating
`Save` for the same idle login and credentials leaves newer nonces intact.
Airlock uses `UpdatePDSNonce` for nonce writes and `Refresh` for rotation.

Use a writable primary with durable commits for all instances. A refresh
reserves a unique revision in a short transaction before contacting the
provider. Reads and competing refreshes wait for the result with their own
contexts. No database connection is held during the provider call. Logout
and nonce updates can proceed, and a late response cannot recreate a row.
Canceling a request stops its wait. The owner has a separate 30-second
callback deadline and up to five seconds to persist the result.

After a crash, readers may wait up to 35 seconds for the reservation to
expire. An expired reservation blocks the session with
`airlock.ErrRefreshUncertain`. Never clear it to retry a token. Delete the
session and request a fresh login. Treat a database rollback or failover
that loses acknowledged writes as a possible token replay and invalidate
affected sessions. See [key rotation](deployment.md#rotating-keys).

### Session lifetime and key versions

`NewSessionStore(db, sessionKey)` uses version 1 and sets no local deadline.
For an absolute lifetime or a [staged key rotation](deployment.md#rotating-keys),
use the configured constructor. This example assumes both keys have already
been distributed to every instance. Supply the resulting store as
`airlock.Stores.Sessions` in the setup above.

```go
import (
    "database/sql"
    "time"

    "github.com/apogeekit/airlock/storage/postgres"
)

func newSessions(db *sql.DB, previousKey, currentKey []byte) (*postgres.SessionStore, error) {
    return postgres.NewSessionStoreWithConfig(db, postgres.SessionStoreConfig{
        Keys:             map[int32][]byte{1: previousKey, 2: currentKey},
        ActiveKeyVersion: 2,
        MaxAge:           30 * 24 * time.Hour,
    })
}
```

| Column | Meaning |
| --- | --- |
| `key_version` | Selects the key for this row. A successful read with a newer active key re-encrypts the current record. |
| `created_at` | Start of this login according to PostgreSQL. |
| `updated_at` | Last write, including refresh coordination, nonce updates and re-encryption. Ordinary reads leave it unchanged. |
| `expires_at` | Absolute login deadline, or `NULL` when `MaxAge` is zero. |

`MaxAge` applies only to new or replacement logins. Supply a non-negative
duration in whole microseconds and
[coordinate the rollout across writers](migration.md#enabling-a-session-lifetime).
Refresh and re-encryption preserve the original deadline. Once it passes,
the store returns `storage.ErrSessionNotFound` and the client requires a
new login, even if the provider would still accept the credentials. An
expired ID stays retired. Airlock generates a fresh ID for each successful
login.

Schedule the optional cleanup statement in [sessions.sql](../storage/postgres/sessions.sql)
to erase expired ciphertext. It retains the digest and metadata so a delayed
`Save` cannot restore old credentials. `Delete` reports an expired login as
missing. Purge those rows only when old saves cannot be replayed. Once a
digest is removed, the store cannot distinguish a stale insert from a new
login. Never queue retries of `Save` or use it to write back a snapshot.

## Implementing another transaction store

Implement `storage.TransactionStore`. Methods must be safe for concurrent
callers on different instances. Return `*storage.StorageError` for backend
failures, keeping private details in its cause.

Preserve `tx.Flow`. A `storage.FlowSignIn` transaction carries the verified
handle, DID and PDS. For `storage.FlowSignUp`, the authorization server is
known but all three identity fields are empty until callback verification.
Use the same browser and state binding for both flows.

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

In a Go test, import `github.com/apogeekit/airlock/fixtures` and call
`session := fixtures.NewSession(t)`. Pass the result to your store's
`Save` method, then check the result of `Get` with `session.SameLogin`.
Each call generates an independent DPoP key and nonce store. The helper
uses dummy tokens and example hosts and makes no network requests.
