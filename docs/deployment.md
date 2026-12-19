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
   database cleanup. Allow outbound DNS and HTTPS. The internal HTTP client
   has a ten-second timeout per request. Set an overall request budget in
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

The PostgreSQL adapter handles the A-to-B step. You must supply a shared
authenticated session backend for C. Sticky routing alone loses logins on
restart. The [cross-instance test](../deployment_test.go) checks the
client contract using independently constructed ciphers. The
[database test](../internal/integration/postgres/transaction_test.go)
exercises atomic transaction claims on real PostgreSQL.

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
- **Session encryption key.** Track the key version for each record. Write
  new records with the new key. On an authenticated session read, open with
  the old key and reseal with the new one under a revision check. A digest
  index alone does not recover the session ID needed to open idle records.
  Retire or invalidate untouched sessions before removing old keys.

Never restore an older usable refresh token from backup. If you cannot
establish which rotations were committed, invalidate the affected sessions.
Track failures by category and latency without logging credentials.
