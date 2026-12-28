# Changelog

## Unreleased · v0.1.0 candidate

Airlock provides confidential AT Protocol OAuth sign-in, signup and authenticated
XRPC for Go 1.26 web applications.

- Create a concrete client with `airlock.New` and publish its configured
  client metadata with `MetadataHandler`.
- Use `StartSignup` on either client with providers advertising `prompt=create`.
  Airlock verifies the returned DID, PDS, issuer and handle before saving
  a session. [Upgrade callback handlers](docs/migration.md#enabling-signup)
  before enabling signup.
- Receive a verified account and a fresh, persisted session ID on callback.
  Keep credentials out of application handlers.
- Use [`ProcedureBytes` and `QueryBytes`](docs/architecture.md#binary-xrpc)
  for bounded binary transfers on the verified PDS. Existing JSON calls
  and stores require no changes.
- Resolve identities and discover providers independently through `identity`
  and `discovery`.
- Share pending logins and authenticated sessions with independent
  [PostgreSQL stores](docs/storage.md#optional-postgresql-stores) or use
  `storage.TransactionCipher` and `storage.SessionCipher` in custom adapters.
- Set an optional absolute lifetime and rotate PostgreSQL session encryption
  keys gradually with `postgres.NewSessionStoreWithConfig`.
- Choose `NewSignIn` for limited stores. Full clients check refresh and nonce
  support during initialization. Network policy is independent of `APP_ENV`
  and `http.DefaultTransport`.

This changes the pre-release import paths and method signatures. Follow
[the migration guide](docs/migration.md) and [deployment checklist](docs/deployment.md).

[Interoperability checks](docs/interop.md) cover live discovery and a local
reference-PDS signup, sign-in, refresh, authenticated account request and
logout. Hosted browser authorization remains unverified.
