# Moving to the root package

The root package replaces the earlier `client`, `model`, `commons` and
`httpclient` imports. Their implementations now live under `internal`.
The [first integration notes](workshop-18a.md) explain the changes.

| Earlier code | Current equivalent |
| --- | --- |
| Extract public key bytes, construct metadata and supply client options | `airlock.New(airlock.Config{...})`. Supply the application signing key and both stores. |
| Serialize the metadata object separately | Mount `oauth.MetadataHandler()` on the public metadata path. |
| `StartAuthorization(ctx, handle, scope, browserID)` | `StartAuthorization(ctx, handle, browserID)` uses `Config.Scope`. |
| `CompleteAuthorization(ctx, rawQuery, browserID)` followed by a manual save | `CompleteAuthorization(ctx, airlock.Callback{BrowserID: browserID, RawQuery: rawQuery})` returns a persisted login. Remove the manual save. |
| Read the DID from a credential-bearing session | Read `login.Account.DID` or use `oauth.GetSession(ctx, login.SessionID)`. |
| `model.Err…`, `model.StorageError` and `client.XRPCError` | Use the corresponding `airlock` errors. |
| `ResolveHandle`, `ResolveDID` and `Discover` on the OAuth client | Use `identity.ResolveHandle`, `identity.ResolveDID`, `identity.Resolve` or `discovery.Discover` independently. |
| `model.Session`, `model.AuthorizationTransaction` and `model.NewSessionCipher` in storage adapters | Use the same names in `storage`. Existing session cipher records retain their version and ID binding. |
| `APP_ENV=development` or `APP_ENV=test` | Opt into `Config.AllowTestHandles` only when needed. HTTP endpoints remain disallowed. |

`airlock.New` requires refresh coordination and atomic nonce writes.
For sign-in and signup without XRPC, use `airlock.NewSignIn` with a basic session store.

Existing stores and pending-login tables require no changes. To opt into
`postgres.NewSessionStore`, apply [sessions.sql](../storage/postgres/sessions.sql)
once and supply a separate session key. The [setup example](storage.md#optional-postgresql-stores)
uses both adapters. The new table starts empty. When changing backends,
drain in-flight refreshes and require a new login unless you migrate the
current records and reservation state safely.

If you installed the earlier six-column `airlock_sessions` table, run the
updated [sessions.sql](../storage/postgres/sessions.sql) as a new migration
before deploying the updated store. It keeps the ciphertext and refresh
reservations intact. Existing rows use key version 1, record the migration
time in `updated_at` and have no absolute deadline. Keep the original key
as version 1. Deploy support for the new columns everywhere before
[rotating keys](deployment.md#rolling-out-a-session-encryption-key) or
[enabling a session lifetime](#enabling-a-session-lifetime).

Applications can define a narrow interface at the call site.

```go
type RecordReader interface {
    Query(context.Context, string, string, url.Values) (json.RawMessage, error)
}

var _ RecordReader = (*airlock.Client)(nil)
```

## Using binary XRPC

`Query` and `Procedure` keep their JSON signatures. Add only the methods
your code needs to a separate interface. [Binary calls](architecture.md#binary-xrpc)
use the same full client, session ID and stores. Existing grants may need
additional permissions, which require a new authorization.

```go
type BinaryReader interface {
    QueryBytes(context.Context, string, string, url.Values, int64) ([]byte, string, error)
}

var _ BinaryReader = (*airlock.Client)(nil)
```

## Enabling signup

Both clients now accept `StartSignup(ctx, providerOrigin, browserID)`. Keep
passing the handle to `StartAuthorization` for sign-in. Reuse the existing
callback and look up the application user by `LoginResult.Account.DID`.
The provider may authorize an account that already exists.

Upgrade all callback handlers before offering signup. Encrypted sign-ins
remain readable by old and new instances. The new reader treats untagged
version 1 records as sign-ins and requires the original DID and PDS.
Signup uses version 2 and requires an upgraded reader. An older instance
can consume a signup transaction and fail to open it.

The PostgreSQL schema and session format are unchanged. Custom transaction
stores should preserve `Flow` and allow a pending signup to have an empty
identity. Adapters using [the transaction cipher](storage.md#implementing-another-transaction-store)
get this behavior automatically.

## Enabling a session lifetime

The instance that saves a new or replacement login sets its deadline.
During a rolling update, a writer still using `MaxAge = 0` can create a
session with `expires_at IS NULL`. Refresh, nonce updates and re-encryption
preserve that value even after every instance has switched.

For a coordinated switch, pause login completion and drain in-flight
saves. Set the same nonzero `MaxAge` on every writer and verify the
configuration before resuming login completion.

If logins must continue, record the result of `SELECT clock_timestamp()`
before the rollout. Once every writer uses the new lifetime and all old
writers have drained, bind that timestamp to `$1` to count logins created
during the rollout without a deadline.

```sql
SELECT count(*) FROM airlock_sessions
WHERE created_at >= $1 AND expires_at IS NULL;
```

With either approach, existing sessions keep their original deadlines,
including `NULL`. Omit the `created_at` filter to include older sessions
and saves that started before the recorded time.

For each affected row, set `expires_at` to `created_at` plus the intended
lifetime or expire it immediately to require a fresh login. Keep the
digest during [expiry cleanup](storage.md#session-lifetime-and-key-versions).
Repeat the check to verify that no affected rows remain.
