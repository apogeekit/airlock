# Deploying Airlock

## Before accepting logins

1. Configure one external HTTPS prefix, the same scope and the same P-256
   signing key on all instances. Mount the metadata and callback paths under
   that prefix. Exclude both routes from ordinary sign-in redirects.
2. Verify the public metadata from outside your network. Expect HTTP 200
   and a JSON document whose `client_id` exactly matches the URL. Preserve
   the entire callback query through proxies and omit it from access logs.
3. Use [shared pending and authenticated stores](storage.md). Apply database
   migrations, check backend health and schedule deletion of expired pending
   records. Plan an OAuth session retention policy for abandoned browsers.
4. Keep clocks synchronized for expiring requests, signed assertions and
   database cleanup. Allow outbound DNS and HTTPS. Requests time out after
   ten seconds unless you set a context deadline for a
   [binary transfer](architecture.md#binary-xrpc). Set an overall budget in
   your handlers for multi-request discovery and authorization.
5. Configure secure cookies, POST request protection, rate limits and
   [secret handling](security.md). Test the intended provider and browser
   with a dedicated test account. Follow the [interop checklist](interop.md).

## Multiple instances

The browser may start on server A and finish on server B. They must share
a transaction store, transaction encryption key and application signing
identity. A successful callback saves to a shared authenticated session
store. Server C must be able to load the session by its opaque ID, refresh
under distributed coordination and persist a nonce without undoing logout.

Use the [PostgreSQL stores](storage.md#optional-postgresql-stores) or
supply your own shared backends. Sticky routing alone loses logins on
restart. The [database tests](../internal/integration/postgres/) exercise
single-use callbacks, refresh coordination, nonce writes and logout
across independent PostgreSQL pools.

## Rotating keys

- **Application signing key.** Airlock publishes one signing key. Existing
  refresh tokens are bound to the key used at authorization. For a planned
  cutover, stop new starts, drain pending logins and switch metadata and
  instances together. Account for provider metadata caches and require a new
  login for sessions bound to the previous key. In an incident, remove the
  compromised key promptly and invalidate affected sessions.
- **Transaction encryption key.** The supplied PostgreSQL adapter uses one
  key per store. Pause new starts for the pending window, clear remaining
  records, then restart all writers and readers on the new key. A custom
  store may instead retain old read keys with explicit key versions.
- **Session encryption key.** Use a dedicated random key for each positive,
  increasing version. Rotate before 2^32 seals per key across all instances,
  including nonce writes, re-encryption and failed writes. For a planned
  rotation, follow the steps below.

### Rolling out a session encryption key

1. Apply the [session migration](migration.md) and deploy the version-aware
   store everywhere. Keep version 1 active while distributing both keys via
   [`SessionStoreConfig`](storage.md#session-lifetime-and-key-versions).
   Wait for all older binaries and their in-flight refreshes to drain.
2. Set `ActiveKeyVersion` to 2 and keep both keys available. New logins use
   the active key. Reads upgrade older rows under a revision and ciphertext
   check. Nonce writes and refresh commits preserve a newer key version
   even on instances still writing version 1. Roll back only to a build
   and configuration that can read every version already written.
3. Once all writers have switched, check the remaining rows with
   `SELECT key_version, count(*) FROM airlock_sessions WHERE octet_length(ciphertext) > 0 GROUP BY key_version`.
   An idle session cannot be re-encrypted from its digest alone. Let it
   migrate on use, expire it or invalidate it deliberately. Run
   [expiry cleanup](storage.md#session-lifetime-and-key-versions) before
   checking counts. Remove the old key only after its encrypted records
   and in-flight operations are gone.

A missing key or failed authentication returns a storage error. Never reuse
a version number for different key material. If a key is compromised,
invalidate the affected sessions instead of relying on gradual migration.

Never restore an older usable refresh token from backup. If you cannot
establish which rotations were committed, invalidate the affected sessions.
Track failures by category and latency without logging credentials.
